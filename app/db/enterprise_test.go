package db

import (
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
