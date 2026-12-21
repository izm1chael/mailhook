package db

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/gorm"
)

// openReleaseTestDB opens a fully migrated test database (SQLite by default,
// or a real Postgres schema when the suite is configured for it).
func openReleaseTestDB(t *testing.T) *DB {
	t.Helper()
	gdb := openTestDB(t, filepath.Join(t.TempDir(), "release.db"))
	return gdb
}

func seedUserActionToken(t *testing.T, gdb *DB, orgID, scanID uint, jti string) *UserActionToken {
	t.Helper()
	token := &UserActionToken{
		JTI:            jti,
		OrganizationID: orgID,
		ScanID:         scanID,
		Purpose:        "release",
		Recipient:      "alice@example.com",
		ExpiresAt:      time.Now().Add(time.Hour),
		CreatedAt:      time.Now(),
	}
	if err := gdb.Create(token).Error; err != nil {
		t.Fatalf("create user action token: %v", err)
	}
	return token
}

func TestSelfServiceMigrationApplied(t *testing.T) {
	gdb := openReleaseTestDB(t)
	for _, model := range []any{&UserActionToken{}, &ReleaseRequest{}} {
		if !gdb.Migrator().HasTable(model) {
			t.Fatalf("%T table missing after migration", model)
		}
	}
	var version SchemaVersion
	if err := gdb.Where("version = ?", 28).First(&version).Error; err != nil {
		t.Fatalf("migration v28 not recorded: %v", err)
	}
	if version.Note == "" {
		t.Fatal("migration v28 has no note")
	}
}

func TestClaimUserActionTokenIsOneTime(t *testing.T) {
	gdb := openReleaseTestDB(t)
	seedUserActionToken(t, gdb, 1, 10, "claim-once")
	now := time.Now()

	var created *ReleaseRequest
	claimed, err := gdb.ClaimUserActionToken("claim-once", now, func(tx *gorm.DB, token *UserActionToken) error {
		created = &ReleaseRequest{
			OrganizationID: token.OrganizationID, ScanID: token.ScanID, TokenID: token.ID,
			RequestedBy: token.Recipient, Status: ReleaseRequestPending,
			CreatedAt: now, UpdatedAt: now,
		}
		return tx.Create(created).Error
	})
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if claimed.ActionedAt == nil || created == nil {
		t.Fatalf("first claim did not consume the token: %+v", claimed)
	}

	if _, err := gdb.ClaimUserActionToken("claim-once", now.Add(time.Minute), nil); !errors.Is(err, ErrUserActionAlreadyHandled) {
		t.Fatalf("second claim = %v, want ErrUserActionAlreadyHandled", err)
	}
	var requests int64
	gdb.Model(&ReleaseRequest{}).Count(&requests)
	if requests != 1 {
		t.Fatalf("release requests = %d, want exactly 1", requests)
	}
}

func TestClaimUserActionTokenRollsBackWithCallback(t *testing.T) {
	gdb := openReleaseTestDB(t)
	seedUserActionToken(t, gdb, 1, 10, "claim-rollback")
	boom := errors.New("boom")
	if _, err := gdb.ClaimUserActionToken("claim-rollback", time.Now(), func(*gorm.DB, *UserActionToken) error {
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("claim = %v, want boom", err)
	}
	var token UserActionToken
	if err := gdb.Where("jti = ?", "claim-rollback").First(&token).Error; err != nil {
		t.Fatalf("reload token: %v", err)
	}
	if token.ActionedAt != nil {
		t.Fatal("token stayed consumed although the callback failed")
	}
}

func TestRevertUserActionToken(t *testing.T) {
	gdb := openReleaseTestDB(t)
	seedUserActionToken(t, gdb, 1, 10, "claim-revert")
	now := time.Now()
	token, err := gdb.ClaimUserActionToken("claim-revert", now, nil)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if token.ActionedAt == nil {
		t.Fatal("claim did not record actioned_at")
	}
	claimedAt := *token.ActionedAt
	if err := gdb.RevertUserActionToken(token.ID, claimedAt); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if _, err := gdb.ClaimUserActionToken("claim-revert", now.Add(time.Second), nil); err != nil {
		t.Fatalf("reclaim after revert: %v", err)
	}
	// A stale revert (the old claim time) must not free a newer claim.
	if err := gdb.RevertUserActionToken(token.ID, claimedAt); err != nil {
		t.Fatalf("stale revert: %v", err)
	}
	var row UserActionToken
	gdb.First(&row, token.ID)
	if row.ActionedAt == nil {
		t.Fatal("stale revert freed an already re-claimed token")
	}
}

func TestDecideReleaseRequestCASAndScope(t *testing.T) {
	gdb := openReleaseTestDB(t)
	req := &ReleaseRequest{OrganizationID: 1, ScanID: 5, Status: ReleaseRequestPending, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := gdb.Create(req).Error; err != nil {
		t.Fatalf("create request: %v", err)
	}
	now := time.Now()

	// A foreign organization cannot decide the request.
	if ok, err := gdb.DecideReleaseRequest(2, req.ID, ReleaseRequestPending, ReleaseRequestApproved, "user:mallory", "", now); err != nil || ok {
		t.Fatalf("foreign decide = %v, %v; want false, nil", ok, err)
	}
	ok, err := gdb.DecideReleaseRequest(1, req.ID, ReleaseRequestPending, ReleaseRequestApproved, "user:analyst", "", now)
	if err != nil || !ok {
		t.Fatalf("first decide = %v, %v; want true, nil", ok, err)
	}
	// The CAS refuses a second decision.
	if ok, err := gdb.DecideReleaseRequest(1, req.ID, ReleaseRequestPending, ReleaseRequestDenied, "user:other", "", now); err != nil || ok {
		t.Fatalf("second decide = %v, %v; want false, nil", ok, err)
	}

	var got ReleaseRequest
	gdb.First(&got, req.ID)
	if got.Status != ReleaseRequestApproved || got.DecidedBy != "user:analyst" || got.DecidedAt == nil {
		t.Fatalf("request = %+v, want approved by analyst", got)
	}
}

func TestRevertReleaseRequest(t *testing.T) {
	gdb := openReleaseTestDB(t)
	req := &ReleaseRequest{OrganizationID: 1, ScanID: 5, Status: ReleaseRequestApproved, DecidedBy: "user:analyst", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := gdb.Create(req).Error; err != nil {
		t.Fatalf("create request: %v", err)
	}
	if err := gdb.RevertReleaseRequest(req.ID, time.Now()); err != nil {
		t.Fatalf("revert: %v", err)
	}
	var got ReleaseRequest
	gdb.First(&got, req.ID)
	if got.Status != ReleaseRequestPending || got.DecidedBy != "" || got.DecidedAt != nil {
		t.Fatalf("request = %+v, want pending", got)
	}
}

func TestCountApprovedReleaseRequests(t *testing.T) {
	gdb := openReleaseTestDB(t)
	now := time.Now()
	rows := []ReleaseRequest{
		{OrganizationID: 1, ScanID: 1, RequestedBy: "alice@example.com", Status: ReleaseRequestApproved, DecidedAt: &now},
		{OrganizationID: 1, ScanID: 2, RequestedBy: "alice@example.com", Status: ReleaseRequestApproved, DecidedAt: &now},
		{OrganizationID: 1, ScanID: 3, RequestedBy: "bob@example.com", Status: ReleaseRequestApproved, DecidedAt: &now},
		{OrganizationID: 1, ScanID: 4, RequestedBy: "alice@example.com", Status: ReleaseRequestPending},
		{OrganizationID: 1, ScanID: 5, RequestedBy: "alice@example.com", Status: ReleaseRequestApproved, DecidedAt: &now},
		{OrganizationID: 2, ScanID: 6, RequestedBy: "alice@example.com", Status: ReleaseRequestApproved, DecidedAt: &now},
	}
	old := now.Add(-48 * time.Hour)
	rows[4].DecidedAt = &old
	for i := range rows {
		rows[i].CreatedAt, rows[i].UpdatedAt = now, now
		if err := gdb.Create(&rows[i]).Error; err != nil {
			t.Fatalf("create request: %v", err)
		}
	}
	n, err := gdb.CountApprovedReleaseRequests(1, "alice@example.com", now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("count = %d, want 2 (org 1, alice, recent, approved)", n)
	}
}
