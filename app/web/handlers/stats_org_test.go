package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

// TestStatsPageIsOrganizationScoped renders the stats page for one
// organization: its own daily rows appear, another organization's do not.
func TestStatsPageIsOrganizationScoped(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	orgA, orgB := twoTestOrgs(t, gdb)

	ownDate := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	foreignDate := time.Now().AddDate(0, 0, -2).Format("2006-01-02")
	for _, stat := range []*db.DailyStat{
		{OrganizationID: orgA.ID, Date: ownDate, Total: 3, Clean: 3},
		{OrganizationID: orgB.ID, Date: foreignDate, Total: 5, Spam: 5},
	} {
		if err := gdb.Create(stat).Error; err != nil {
			t.Fatalf("seed daily stat: %v", err)
		}
	}

	h := NewDashboardHandler(gdb, nil, t.TempDir(), orgScopeTestLogger())
	req := requestForOrg(http.MethodGet, "/stats", orgA.ID, 1)
	req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: "nonce.signature"})
	rec := httptest.NewRecorder()
	h.GetStats(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, ownDate) {
		t.Errorf("stats page is missing the organization's own daily row %q", ownDate)
	}
	if strings.Contains(body, foreignDate) {
		t.Errorf("stats page leaked another organization's daily row %q", foreignDate)
	}
}
