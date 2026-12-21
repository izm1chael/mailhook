package db

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/gorm"
)

func appendTestEnterpriseAudit(t *testing.T, gdb *DB, orgID uint, action string) *EnterpriseAuditLog {
	t.Helper()
	entry := &EnterpriseAuditLog{
		OrganizationID: orgID,
		UserID:         7,
		Actor:          "user:test",
		Action:         action,
		ResourceType:   "user",
		ResourceID:     "42",
		IPAddress:      "192.0.2.10",
		UserAgent:      "audit-test",
		Details:        AuditDetails(map[string]any{"action": action}),
	}
	if err := gdb.AuditEnterprise(entry); err != nil {
		t.Fatalf("append enterprise audit %s: %v", action, err)
	}
	return entry
}

func TestEnterpriseAuditChainAppendAndVerify(t *testing.T) {
	gdb := newAuditTestDB(t)
	first := appendTestEnterpriseAudit(t, gdb, 1, "USER_CREATED")
	second := appendTestEnterpriseAudit(t, gdb, 1, "POLICY_SAVED")

	if first.PrevHash != "" || first.EntryHash == "" {
		t.Fatalf("first entry prev=%q hash=%q, want empty prev and a hash", first.PrevHash, first.EntryHash)
	}
	if second.PrevHash != first.EntryHash {
		t.Fatalf("second prev = %q, want first hash %q", second.PrevHash, first.EntryHash)
	}
	status, err := gdb.VerifyEnterpriseAuditChain(1)
	if err != nil {
		t.Fatalf("verify enterprise chain: %v", err)
	}
	if !status.OK || status.Entries != 2 || status.Chain != AuditChainEnterprise {
		t.Fatalf("enterprise verify = %+v, want OK with 2 entries", status)
	}

	// The combined verifier reports each chain independently.
	appendTestAudit(t, gdb, 1, "RELEASE")
	combined, err := gdb.VerifyAuditChains(1)
	if err != nil {
		t.Fatalf("verify chains: %v", err)
	}
	if !combined.OK || !combined.Audit.OK || !combined.Enterprise.OK {
		t.Fatalf("combined verify = %+v, want both chains OK", combined)
	}
	if combined.Audit.Entries != 1 || combined.Enterprise.Entries != 2 {
		t.Fatalf("combined entries = audit %d enterprise %d, want 1/2",
			combined.Audit.Entries, combined.Enterprise.Entries)
	}
}

// TestEnterpriseAuditDirectCreateIsSealed proves the BeforeCreate hook, not the
// AuditEnterprise helper, is what keeps writers inside the chain.
func TestEnterpriseAuditDirectCreateIsSealed(t *testing.T) {
	gdb := newAuditTestDB(t)
	first := appendTestEnterpriseAudit(t, gdb, 1, "USER_CREATED")

	direct := &EnterpriseAuditLog{OrganizationID: 1, Actor: "system", Action: "DIRECT_CREATE"}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(direct).Error }); err != nil {
		t.Fatalf("direct create: %v", err)
	}
	if direct.EntryHash == "" || direct.PrevHash != first.EntryHash {
		t.Fatalf("direct entry prev=%q hash=%q, want chained to %q", direct.PrevHash, direct.EntryHash, first.EntryHash)
	}
	if status, err := gdb.VerifyEnterpriseAuditChain(1); err != nil || !status.OK || status.Entries != 2 {
		t.Fatalf("verify after direct create = %+v, %v; want OK with 2 entries", status, err)
	}
}

func TestEnterpriseAuditChainDetectsTamperAndDelete(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		gdb := newAuditTestDB(t)
		appendTestEnterpriseAudit(t, gdb, 1, "USER_CREATED")
		second := appendTestEnterpriseAudit(t, gdb, 1, "POLICY_SAVED")
		appendTestEnterpriseAudit(t, gdb, 1, "USER_DELETED")

		dropAuditGuardsForTest(t, gdb)
		if err := gdb.Model(&EnterpriseAuditLog{}).Where("id = ?", second.ID).Update("action", "REWRITTEN").Error; err != nil {
			t.Fatalf("tamper: %v", err)
		}
		status, err := gdb.VerifyEnterpriseAuditChain(1)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if status.OK || status.BrokenAt != second.ID {
			t.Fatalf("verify = %+v, want failure at %d", status, second.ID)
		}
		combined, err := gdb.VerifyAuditChains(1)
		if err != nil || combined.OK {
			t.Fatalf("combined verify = %+v, %v; want overall failure", combined, err)
		}
	})

	t.Run("delete middle", func(t *testing.T) {
		gdb := newAuditTestDB(t)
		appendTestEnterpriseAudit(t, gdb, 1, "USER_CREATED")
		middle := appendTestEnterpriseAudit(t, gdb, 1, "POLICY_SAVED")
		appendTestEnterpriseAudit(t, gdb, 1, "USER_DELETED")

		dropAuditGuardsForTest(t, gdb)
		if err := gdb.Delete(&EnterpriseAuditLog{}, middle.ID).Error; err != nil {
			t.Fatalf("delete: %v", err)
		}
		if status, err := gdb.VerifyEnterpriseAuditChain(1); err != nil || status.OK {
			t.Fatalf("verify after delete = %+v, %v; want failure", status, err)
		}
	})
}

func TestEnterpriseAuditAppendOnlyTriggers(t *testing.T) {
	gdb := newAuditTestDB(t)
	entry := appendTestEnterpriseAudit(t, gdb, 1, "USER_CREATED")
	if err := gdb.Model(&EnterpriseAuditLog{}).Where("id = ?", entry.ID).Update("actor", "x").Error; err == nil {
		t.Fatal("enterprise audit update was not blocked by the append-only trigger")
	}
	if err := gdb.Delete(&EnterpriseAuditLog{}, entry.ID).Error; err == nil {
		t.Fatal("enterprise audit delete was not blocked by the append-only trigger")
	}
}

func TestEnterpriseAuditBackfillSealsLegacyRows(t *testing.T) {
	gdb := newAuditTestDB(t)
	dropAuditGuardsForTest(t, gdb)
	// Raw inserts model rows written before the hash columns existed. Details is
	// NULL on purpose: the canonical encoder must treat it like {}.
	for _, action := range []string{"LEGACY_ONE", "LEGACY_TWO"} {
		if err := gdb.Exec(`INSERT INTO enterprise_audit_logs
			(organization_id, user_id, actor, action, resource_type, resource_id, ip_address, user_agent, details, prev_hash, entry_hash, created_at)
			VALUES (1, 3, 'user:legacy', ?, 'user', '9', '192.0.2.1', 'legacy', NULL, '', '', ?)`,
			action, "2024-01-01 10:00:00+00:00").Error; err != nil {
			t.Fatalf("insert legacy enterprise row: %v", err)
		}
	}
	if err := gdb.Write(migrateV16EnterpriseAuditChain); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	status, err := gdb.VerifyEnterpriseAuditChain(1)
	if err != nil || !status.OK || status.Entries != 2 {
		t.Fatalf("verify after backfill = %+v, %v; want OK with 2 entries", status, err)
	}
	// Re-running must be idempotent (triggers are reinstalled by Migrate only,
	// so drop them again first, exactly like a retried migration would).
	dropAuditGuardsForTest(t, gdb)
	if err := gdb.Write(migrateV16EnterpriseAuditChain); err != nil {
		t.Fatalf("backfill rerun: %v", err)
	}
	if status, err = gdb.VerifyEnterpriseAuditChain(1); err != nil || !status.OK {
		t.Fatalf("verify after rerun = %+v, %v; want OK", status, err)
	}
}

func TestEnterpriseAuditAnchor(t *testing.T) {
	gdb := newAuditTestDB(t)
	dir := t.TempDir()
	appendTestEnterpriseAudit(t, gdb, 1, "USER_CREATED")
	appendTestEnterpriseAudit(t, gdb, 1, "POLICY_SAVED")

	anchors, err := gdb.WriteAuditAnchors(dir)
	if err != nil {
		t.Fatalf("write anchors: %v", err)
	}
	if len(anchors) != 1 || anchors[0].Chain != AuditChainEnterprise {
		t.Fatalf("anchors = %+v, want one enterprise anchor", anchors)
	}
	path := filepath.Join(dir, "enterprise-audit-anchor-1.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("enterprise anchor file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("anchor mode = %o, want 600", info.Mode().Perm())
	}

	sink := FileAnchorSink{DataDir: dir}
	compare := func() *AuditAnchorStatus {
		t.Helper()
		status, err := gdb.CompareAnchor(context.Background(), 1, AuditChainEnterprise, sink)
		if err != nil {
			t.Fatalf("compare: %v", err)
		}
		return status
	}
	if status := compare(); status.Status != "match" {
		t.Fatalf("compare = %+v, want match", status)
	}
	appendTestEnterpriseAudit(t, gdb, 1, "USER_DELETED")
	if status := compare(); status.Status != "extended" {
		t.Fatalf("compare after append = %+v, want extended", status)
	}
	dropAuditGuardsForTest(t, gdb)
	for i := 0; i < 2; i++ {
		var last EnterpriseAuditLog
		if err := gdb.Order("id DESC").First(&last).Error; err != nil {
			t.Fatalf("load head: %v", err)
		}
		if err := gdb.Delete(&EnterpriseAuditLog{}, last.ID).Error; err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}
	if status := compare(); status.Status != "mismatch" {
		t.Fatalf("compare after truncation = %+v, want mismatch", status)
	}
}

// memoryAnchorSource is a minimal readable sink for testing source selection.
type memoryAnchorSource struct{ anchor *AuditAnchor }

func (m memoryAnchorSource) ReadAnchor(context.Context, uint, string) (*AuditAnchor, error) {
	return m.anchor, nil
}

func TestCompareAnchorPicksNewestSource(t *testing.T) {
	gdb := newAuditTestDB(t)
	appendTestAudit(t, gdb, 1, "RELEASE")
	status, err := gdb.VerifyAuditChain(1)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	head := status.HeadHash
	old := memoryAnchorSource{anchor: &AuditAnchor{OrganizationID: 1, Chain: AuditChainActions, Count: 0, HeadHash: "", Timestamp: time.Unix(100, 0).UTC()}}
	newer := memoryAnchorSource{anchor: &AuditAnchor{OrganizationID: 1, Chain: AuditChainActions, Count: 1, HeadHash: head, Timestamp: time.Unix(200, 0).UTC()}}

	// Order must not matter: the newest anchor wins.
	for _, sources := range [][]AnchorSource{{old, newer}, {newer, old}} {
		got, err := gdb.CompareAnchor(context.Background(), 1, AuditChainActions, sources...)
		if err != nil {
			t.Fatalf("compare: %v", err)
		}
		if got.Status != "match" || got.Anchor != newer.anchor {
			t.Fatalf("compare = %+v, want match against newest anchor", got)
		}
	}
}

func TestHTTPAnchorSink(t *testing.T) {
	anchor := AuditAnchor{
		OrganizationID: 7,
		Chain:          AuditChainEnterprise,
		Count:          3,
		HeadHash:       "abc123",
		Timestamp:      time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}

	t.Run("posts JSON with bearer token", func(t *testing.T) {
		var received AuditAnchor
		var authorization, contentType, method string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authorization = r.Header.Get("Authorization")
			contentType = r.Header.Get("Content-Type")
			method = r.Method
			if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
				t.Errorf("decode anchor: %v", err)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		sink := &HTTPAnchorSink{URL: srv.URL, Token: "anchor-secret"}
		if err := sink.WriteAnchor(context.Background(), anchor); err != nil {
			t.Fatalf("write anchor: %v", err)
		}
		if method != http.MethodPost || contentType != "application/json" {
			t.Fatalf("request = %s %q, want POST application/json", method, contentType)
		}
		if authorization != "Bearer anchor-secret" {
			t.Fatalf("authorization = %q, want bearer token", authorization)
		}
		if received.OrganizationID != anchor.OrganizationID || received.Chain != anchor.Chain ||
			received.Count != anchor.Count || received.HeadHash != anchor.HeadHash ||
			!received.Timestamp.Equal(anchor.Timestamp) {
			t.Fatalf("received = %+v, want %+v", received, anchor)
		}
	})

	t.Run("omits auth header without token", func(t *testing.T) {
		var authorization string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authorization = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := (&HTTPAnchorSink{URL: srv.URL}).WriteAnchor(context.Background(), anchor); err != nil {
			t.Fatalf("write anchor: %v", err)
		}
		if authorization != "" {
			t.Fatalf("authorization = %q, want empty", authorization)
		}
	})

	t.Run("non-200 response is an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "anchor service down", http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		err := (&HTTPAnchorSink{URL: srv.URL}).WriteAnchor(context.Background(), anchor)
		if err == nil {
			t.Fatal("non-200 response did not return an error")
		}
	})

	t.Run("timeout is an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(200 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if err := (&HTTPAnchorSink{URL: srv.URL}).WriteAnchor(ctx, anchor); err == nil {
			t.Fatal("timed-out request did not return an error")
		}
	})
}

func TestDefaultAnchorSinksReadsEnvironment(t *testing.T) {
	t.Setenv(auditAnchorURLEnv, "https://anchor.example/ingest")
	t.Setenv(auditAnchorTokenEnv, "tok")
	sinks := DefaultAnchorSinks("/var/lib/mailhook")
	if len(sinks) != 2 {
		t.Fatalf("sinks = %d, want file plus HTTP", len(sinks))
	}
	if _, ok := sinks[0].(FileAnchorSink); !ok {
		t.Fatalf("first sink = %T, want FileAnchorSink", sinks[0])
	}
	httpSink, ok := sinks[1].(*HTTPAnchorSink)
	if !ok || httpSink.URL != "https://anchor.example/ingest" || httpSink.Token != "tok" {
		t.Fatalf("HTTP sink = %+v, want URL and token from environment", sinks[1])
	}

	t.Setenv(auditAnchorURLEnv, "")
	if sinks := DefaultAnchorSinks(""); len(sinks) != 0 {
		t.Fatalf("sinks without data dir or URL = %d, want none", len(sinks))
	}
}

// TestEnterpriseAuditDetailsRoundTrip guards the json-vs-jsonb choice: jsonb
// normalizes whitespace and key order, so a multi-key Details value would stop
// matching its sealed hash after being read back.
func TestEnterpriseAuditDetailsRoundTrip(t *testing.T) {
	gdb := newAuditTestDB(t)
	entry := &EnterpriseAuditLog{
		OrganizationID: 1,
		Actor:          "user:test",
		Action:         "DETAILS_TEST",
		Details:        AuditDetails(map[string]any{"z": 1, "a": "two", "nested": map[string]any{"y": 2, "x": 3}}),
	}
	if err := gdb.AuditEnterprise(entry); err != nil {
		t.Fatalf("append enterprise audit: %v", err)
	}
	status, err := gdb.VerifyEnterpriseAuditChain(1)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !status.OK {
		t.Fatalf("verify = %+v, want an intact chain after a Details round-trip", status)
	}
}
