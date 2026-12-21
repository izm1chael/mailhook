package db

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestClaimIngestionEventsReclaimsExpiredLease(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	event := &IngestionEvent{ConnectorID: 1, Provider: "microsoft365", ExternalEventID: "evt-1", EventType: "message"}
	created, err := gdb.EnqueueIngestionEvent(event)
	if err != nil || !created {
		t.Fatalf("enqueue: created=%v err=%v", created, err)
	}

	claimed, err := gdb.ClaimIngestionEvents(10)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Status != EventStatusProcessing || claimed[0].Attempts != 1 {
		t.Fatalf("first claim = %+v", claimed)
	}

	// A fresh processing row is leased and must not be claimed again.
	if again, err := gdb.ClaimIngestionEvents(10); err != nil || len(again) != 0 {
		t.Fatalf("fresh lease reclaimed: events=%v err=%v", again, err)
	}

	// Simulate a worker crash: the lease timestamp is older than the lease.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&IngestionEvent{}).Where("id = ?", event.ID).
			UpdateColumn("updated_at", time.Now().Add(-ingestionProcessingLease-time.Minute)).Error
	}); err != nil {
		t.Fatalf("expire lease: %v", err)
	}

	reclaimed, err := gdb.ClaimIngestionEvents(10)
	if err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if len(reclaimed) != 1 || reclaimed[0].ID != event.ID || reclaimed[0].Attempts != 2 {
		t.Fatalf("reclaimed = %+v, want id %d attempts 2", reclaimed, event.ID)
	}
}

// TestIngestionCompletionIsFenced: only the worker holding the current claim
// may complete/fail; a stale claim identity is rejected.
func TestIngestionCompletionIsFenced(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	event := &IngestionEvent{ConnectorID: 1, Provider: "microsoft365", ExternalEventID: "evt-fenced", EventType: "message"}
	if _, err := gdb.EnqueueIngestionEvent(event); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	claimed, err := gdb.ClaimIngestionEvents(10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: events=%v err=%v", claimed, err)
	}
	claim := claimed[0]

	if err := gdb.CompleteIngestionEvent(claim.ID, claim.UpdatedAt.Add(-time.Second)); !errors.Is(err, ErrIngestionLeaseLost) {
		t.Fatalf("stale complete err = %v, want ErrIngestionLeaseLost", err)
	}
	if err := gdb.FailIngestionEvent(claim.ID, claim.Attempts, claim.UpdatedAt.Add(-time.Second), errors.New("boom")); !errors.Is(err, ErrIngestionLeaseLost) {
		t.Fatalf("stale fail err = %v, want ErrIngestionLeaseLost", err)
	}
	if err := gdb.CompleteIngestionEvent(claim.ID, claim.UpdatedAt); err != nil {
		t.Fatalf("owner complete: %v", err)
	}
	var row IngestionEvent
	if err := gdb.First(&row, claim.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if row.Status != EventStatusCompleted {
		t.Errorf("status = %q, want completed", row.Status)
	}
}

// TestReleaseIngestionEventDoesNotConsumeAttempt: a non-owner returns a
// claimed event to pending and the attempt counter is restored.
func TestReleaseIngestionEventDoesNotConsumeAttempt(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	event := &IngestionEvent{ConnectorID: 1, Provider: "microsoft365", ExternalEventID: "evt-release", EventType: "message"}
	if _, err := gdb.EnqueueIngestionEvent(event); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	claimed, err := gdb.ClaimIngestionEvents(10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: events=%v err=%v", claimed, err)
	}
	if err := gdb.ReleaseIngestionEvent(claimed[0].ID, claimed[0].UpdatedAt); err != nil {
		t.Fatalf("release: %v", err)
	}
	var row IngestionEvent
	if err := gdb.First(&row, claimed[0].ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if row.Status != EventStatusPending || row.Attempts != 0 {
		t.Errorf("released event = status %q attempts %d, want pending/0", row.Status, row.Attempts)
	}
	// A stale release (the event was reclaimed meanwhile) must be rejected.
	again, err := gdb.ClaimIngestionEvents(10)
	if err != nil || len(again) != 1 {
		t.Fatalf("reclaim: events=%v err=%v", again, err)
	}
	if err := gdb.ReleaseIngestionEvent(claimed[0].ID, claimed[0].UpdatedAt); !errors.Is(err, ErrIngestionLeaseLost) {
		t.Fatalf("stale release err = %v, want ErrIngestionLeaseLost", err)
	}
	if err := gdb.CompleteIngestionEvent(again[0].ID, again[0].UpdatedAt); err != nil {
		t.Fatalf("owner complete: %v", err)
	}
}

// TestReserveMessageReceiptConflict: the insert is ON CONFLICT DO NOTHING, so
// a second reservation of the same provider message is refused, not an error.
func TestReserveMessageReceiptConflict(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	reserved, err := gdb.ReserveMessageReceipt(1, 2, "msg-1", "<msg-1@example>")
	if err != nil || !reserved {
		t.Fatalf("first reserve = %v, %v", reserved, err)
	}
	reserved, err = gdb.ReserveMessageReceipt(1, 2, "msg-1", "<msg-1@example>")
	if err != nil || reserved {
		t.Fatalf("second reserve = %v, %v; want not reserved and no error", reserved, err)
	}
	if err := gdb.CompleteMessageReceipt(1, 2, "msg-1", 9); err != nil {
		t.Fatalf("complete: %v", err)
	}
	reserved, err = gdb.ReserveMessageReceipt(1, 2, "msg-1", "<msg-1@example>")
	if err != nil || reserved {
		t.Fatalf("reserve after completion = %v, %v; want not reserved", reserved, err)
	}
}

// TestCompareAndSwapSyncCursor: only one writer can advance a cursor from the
// same previous value, on both dialects.
func TestCompareAndSwapSyncCursor(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	resetEncryptionState(t)
	if err := SetEncryptionKey(bytesOf(0xab)); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}

	swapped, err := gdb.CompareAndSwapSyncCursor(1, 2, "inbox", "", "page-1")
	if err != nil || !swapped {
		t.Fatalf("initial swap = %v, %v", swapped, err)
	}
	swapped, err = gdb.CompareAndSwapSyncCursor(1, 2, "inbox", "", "stale-page")
	if err != nil || swapped {
		t.Fatalf("stale swap = %v, %v; want rejected", swapped, err)
	}
	if cursor, err := gdb.LoadSyncCursor(1, 2, "inbox"); err != nil || cursor != "page-1" {
		t.Fatalf("cursor = %q, %v; want page-1", cursor, err)
	}

	// Two concurrent writers starting from the same cursor: exactly one wins.
	const writers = 2
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			ok, err := gdb.CompareAndSwapSyncCursor(1, 2, "inbox", "page-1", "page-2-writer")
			if err != nil {
				t.Errorf("writer %d: %v", n, err)
				return
			}
			if ok {
				wins.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d writers advanced the cursor, want exactly 1", wins.Load())
	}
}

// TestProviderSubscriptionRenewCAS: renewal only applies while the row is
// active, and the connector's client state is stable across reloads.
func TestProviderSubscriptionRenewCAS(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	resetEncryptionState(t)
	if err := SetEncryptionKey(bytesOf(0xac)); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}

	sub := &ProviderSubscription{
		ConnectorID: 3, MailboxID: 4, ExternalID: "sub-1", Resource: "users/4/messages",
		ClientState: "stable-state", ExpiresAt: time.Now().Add(time.Hour), Status: "active",
	}
	if err := gdb.SaveProviderSubscription(sub); err != nil {
		t.Fatalf("save subscription: %v", err)
	}
	state, err := gdb.ConnectorClientState(3)
	if err != nil || state != "stable-state" {
		t.Fatalf("client state = %q, %v; want stable-state", state, err)
	}

	expires := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	renewed, err := gdb.RenewProviderSubscription("sub-1", expires, "users/4/messages", time.Now())
	if err != nil || !renewed {
		t.Fatalf("renew = %v, %v", renewed, err)
	}
	if err := gdb.Exec("UPDATE provider_subscriptions SET status = ? WHERE external_id = ?", "removed", "sub-1").Error; err != nil {
		t.Fatalf("mark removed: %v", err)
	}
	renewed, err = gdb.RenewProviderSubscription("sub-1", expires, "", time.Now())
	if err != nil || renewed {
		t.Fatalf("renew of inactive subscription = %v, %v; want rejected", renewed, err)
	}
}

func TestSaveOAuthCredentialPreservesTokenState(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	resetEncryptionState(t)
	if err := SetEncryptionKey(bytesOf(0xcc)); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}

	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	initial := &OAuthCredential{
		ConnectorID:    7,
		TenantID:       "tenant-1",
		ClientID:       "client-1",
		ClientSecret:   "secret-1",
		AccessToken:    "access-1",
		RefreshToken:   "refresh-1",
		TokenExpiresAt: &expires,
		Scopes:         "scope-1",
		Metadata:       "metadata-1",
	}
	if err := gdb.SaveOAuthCredential(initial); err != nil {
		t.Fatalf("initial save: %v", err)
	}

	// Provisioning-style partial save on restart: only static config is set.
	partial := &OAuthCredential{
		ConnectorID:  7,
		TenantID:     "tenant-2",
		ClientID:     "client-2",
		ClientSecret: "secret-2",
		Scopes:       "scope-2",
	}
	if err := gdb.SaveOAuthCredential(partial); err != nil {
		t.Fatalf("partial save: %v", err)
	}

	var got OAuthCredential
	if err := gdb.Where("connector_id = ?", 7).First(&got).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.TenantID != "tenant-2" || got.ClientID != "client-2" || got.ClientSecret != "secret-2" || got.Scopes != "scope-2" {
		t.Errorf("static config not updated: %+v", got)
	}
	if got.AccessToken != "access-1" || got.RefreshToken != "refresh-1" {
		t.Errorf("tokens wiped: access=%q refresh=%q", got.AccessToken, got.RefreshToken)
	}
	if got.TokenExpiresAt == nil || !got.TokenExpiresAt.Equal(expires) {
		t.Errorf("token expiry wiped: %v", got.TokenExpiresAt)
	}
	if got.Metadata != "metadata-1" {
		t.Errorf("metadata wiped: %q", got.Metadata)
	}
}
