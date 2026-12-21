package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izm1chael/mailhook/db"
)

func auditVerifyResponse(t *testing.T, h *DashboardHandler, orgID uint) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h.GetAuditVerification(rec, requestForOrg(http.MethodGet, "/api/audit/verify", orgID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("verify status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode verify: %v", err)
	}
	return resp
}

func TestAuditVerificationReportsBothChains(t *testing.T) {
	gdb := newTestDB(t)
	org, _ := twoTestOrgs(t, gdb)
	dir := t.TempDir()
	if err := gdb.AppendAudit(&db.AuditLog{OrganizationID: org.ID, Action: "RELEASE", Actor: "user:a"}); err != nil {
		t.Fatalf("append audit: %v", err)
	}
	if err := gdb.AuditEnterprise(&db.EnterpriseAuditLog{OrganizationID: org.ID, Actor: "user:a", Action: "USER_CREATED"}); err != nil {
		t.Fatalf("append enterprise audit: %v", err)
	}
	if _, err := gdb.WriteAuditAnchors(dir); err != nil {
		t.Fatalf("write anchors: %v", err)
	}
	h := NewDashboardHandler(gdb, nil, dir, orgScopeTestLogger())

	resp := auditVerifyResponse(t, h, org.ID)
	if resp["ok"] != true {
		t.Fatalf("ok = %v, want true (%v)", resp["ok"], resp)
	}
	if resp["anchor_status"] != "match" || resp["enterprise_anchor_status"] != "match" {
		t.Fatalf("anchor status = %v/%v, want match/match", resp["anchor_status"], resp["enterprise_anchor_status"])
	}
	enterprise, ok := resp["enterprise"].(map[string]any)
	if !ok {
		t.Fatalf("enterprise status missing from %v", resp)
	}
	if enterprise["ok"] != true || enterprise["entries"].(float64) != 1 {
		t.Fatalf("enterprise = %v, want OK with 1 entry", enterprise)
	}

	// Tamper with the enterprise chain only: the scan-action chain must stay OK
	// while the overall result fails.
	dropGuard := "DROP TRIGGER IF EXISTS enterprise_audit_logs_append_only_update"
	if gdb.Dialect().Name() == db.PostgresDriver {
		dropGuard += " ON enterprise_audit_logs"
	}
	if err := gdb.Exec(dropGuard).Error; err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if err := gdb.Model(&db.EnterpriseAuditLog{}).Where("organization_id = ?", org.ID).Update("actor", "attacker").Error; err != nil {
		t.Fatalf("tamper: %v", err)
	}
	resp = auditVerifyResponse(t, h, org.ID)
	if resp["ok"] != false {
		t.Fatalf("ok after enterprise tamper = %v, want false", resp["ok"])
	}
	if audit := resp["audit"].(map[string]any); audit["ok"] != true {
		t.Fatalf("action chain = %v, want untouched", audit)
	}
	if enterprise := resp["enterprise"].(map[string]any); enterprise["ok"] != false {
		t.Fatalf("enterprise chain = %v, want tamper detected", enterprise)
	}
}
