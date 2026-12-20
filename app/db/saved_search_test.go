package db

import (
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"
)

func TestCanonicalScanFilterQuery(t *testing.T) {
	allKeys := url.Values{
		"status":     {"QUARANTINED"},
		"verdict":    {"PHISH"},
		"source":     {SourceBackfill},
		"account":    {"alice@example.com"},
		"from":       {"billing@evil.test"},
		"to":         {"alice@example.com"},
		"subject":    {"Invoice #1"},
		"message_id": {"<a1@evil.test>"},
		"q":          {"invoice urgent"},
		"from_date":  {"2024-01-01"},
		"to_date":    {"2024-02-29"},
	}
	overlongTotal := "q=" + url.QueryEscape(strings.Repeat("é", 256)) +
		"&subject=" + url.QueryEscape(strings.Repeat("é", 128))

	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"empty", "", "", false},
		{"whitespace only", "  ", "", false},
		{"leading question mark", "?status=INBOX", "status=INBOX", false},
		{"every key", "status=quarantined&verdict=phish&source=BACKFILL&account=alice%40example.com" +
			"&from=billing%40evil.test&to=alice%40example.com&subject=Invoice+%231" +
			"&message_id=%3Ca1%40evil.test%3E&q=invoice+urgent&from_date=2024-01-01&to_date=2024-02-29",
			allKeys.Encode(), false},
		{"canonical order", "verdict=phish&status=quarantined", "status=QUARANTINED&verdict=PHISH", false},
		{"page stripped", "page=2&page_size=50", "", false},
		{"page stripped beside filters", "page_size=25&q=hello&page=2", "q=hello", false},
		{"unknown key", "foo=bar", "", true},
		{"repeated key", "status=INBOX&status=DELETED", "", true},
		{"empty value", "status=", "", true},
		{"bad status", "status=bogus", "", true},
		{"bad verdict", "verdict=bogus", "", true},
		{"bad source", "source=live", "", true},
		{"bad date format", "from_date=01/02/2024", "", true},
		{"bad date value", "to_date=2024-13-01", "", true},
		{"overlong q", "q=" + strings.Repeat("a", savedSearchMaxQ+1), "", true},
		{"overlong value", "subject=" + strings.Repeat("a", savedSearchMaxValue+1), "", true},
		{"overlong query", overlongTotal, "", true},
		{"control character", "subject=line%0Abreak", "", true},
		{"invalid escape", "q=%zz", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalScanFilterQuery(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("CanonicalScanFilterQuery(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalScanFilterQuery(%q): %v", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("CanonicalScanFilterQuery(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestRevalidateSavedSearchQueryIgnoresUnknownKeys(t *testing.T) {
	got, err := RevalidateSavedSearchQuery("retired=1&status=inbox&q=hello&page=2")
	if err != nil {
		t.Fatalf("RevalidateSavedSearchQuery: %v", err)
	}
	if want := "q=hello&status=INBOX"; got != want {
		t.Errorf("RevalidateSavedSearchQuery = %q, want %q", got, want)
	}
	if got, err := RevalidateSavedSearchQuery("retired=1"); err != nil || got != "" {
		t.Errorf("unknown-only query = %q, %v; want empty, nil", got, err)
	}
	// Known keys are still validated at apply time.
	if _, err := RevalidateSavedSearchQuery("status=bogus"); err == nil {
		t.Error("RevalidateSavedSearchQuery accepted an invalid status")
	}
}

func TestSavedSearchCRUDIsOrganizationScoped(t *testing.T) {
	gdb := openTestDB(t, filepath.Join(t.TempDir(), "saved-search.db"))
	orgA, err := gdb.EnsureOrganization("org-a", "Org A")
	if err != nil {
		t.Fatalf("org A: %v", err)
	}
	orgB, err := gdb.EnsureOrganization("org-b", "Org B")
	if err != nil {
		t.Fatalf("org B: %v", err)
	}

	own := &SavedSearch{OrganizationID: orgA.ID, OwnerID: 1, Owner: "alice", Name: "B mine", Query: "status=INBOX"}
	if err := gdb.CreateSavedSearch(own); err != nil {
		t.Fatalf("create own: %v", err)
	}
	dup := &SavedSearch{OrganizationID: orgA.ID, OwnerID: 1, Owner: "alice", Name: "B mine", Query: "q=x"}
	if err := gdb.CreateSavedSearch(dup); !errors.Is(err, ErrDuplicateName) {
		t.Fatalf("duplicate create error = %v, want ErrDuplicateName", err)
	}
	// The same name is allowed for a different owner.
	other := &SavedSearch{OrganizationID: orgA.ID, OwnerID: 2, Owner: "bob", Name: "B mine", Query: "q=bob"}
	if err := gdb.CreateSavedSearch(other); err != nil {
		t.Fatalf("create other owner: %v", err)
	}
	shared := &SavedSearch{OrganizationID: orgA.ID, OwnerID: 2, Owner: "bob", Name: "A shared", Query: "verdict=PHISH", Shared: true}
	if err := gdb.CreateSavedSearch(shared); err != nil {
		t.Fatalf("create shared: %v", err)
	}
	foreign := &SavedSearch{OrganizationID: orgB.ID, OwnerID: 1, Owner: "alice", Name: "A shared", Query: "q=foreign"}
	if err := gdb.CreateSavedSearch(foreign); err != nil {
		t.Fatalf("create foreign: %v", err)
	}

	rows, err := gdb.ListSavedSearchesForUser(orgA.ID, 1)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var names []string
	for _, row := range rows {
		names = append(names, row.Name)
	}
	if want := []string{"B mine", "A shared"}; strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("list names = %v, want %v (unshared first, then shared, name order)", names, want)
	}

	// Cross-organization ids are not readable, updatable or deletable.
	if _, err := gdb.GetSavedSearch(orgA.ID, foreign.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("cross-org get error = %v, want not found", err)
	}
	foreign.Name = "hijacked"
	if err := gdb.UpdateSavedSearch(orgA.ID, foreign); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("cross-org update error = %v, want not found", err)
	}
	if err := gdb.DeleteSavedSearch(orgA.ID, foreign.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("cross-org delete error = %v, want not found", err)
	}
	var reloaded SavedSearch
	if err := gdb.First(&reloaded, foreign.ID).Error; err != nil || reloaded.Name != "A shared" {
		t.Fatalf("foreign row changed: %+v (err %v)", reloaded, err)
	}

	// Owner update works and a rename collision is reported as ErrDuplicateName.
	own.Name = "B renamed"
	if err := gdb.UpdateSavedSearch(orgA.ID, own); err != nil {
		t.Fatalf("update own: %v", err)
	}
	own.Name = "A shared" // owned by bob, but same owner? no: other row for owner 1 does not exist, so allowed
	if err := gdb.UpdateSavedSearch(orgA.ID, own); err != nil {
		t.Fatalf("rename to a name owned by someone else: %v", err)
	}
	second := &SavedSearch{OrganizationID: orgA.ID, OwnerID: 1, Owner: "alice", Name: "C second", Query: "q=2"}
	if err := gdb.CreateSavedSearch(second); err != nil {
		t.Fatalf("create second: %v", err)
	}
	second.Name = "A shared"
	if err := gdb.UpdateSavedSearch(orgA.ID, second); !errors.Is(err, ErrDuplicateName) {
		t.Errorf("rename collision error = %v, want ErrDuplicateName", err)
	}

	if err := gdb.DeleteSavedSearch(orgA.ID, own.ID); err != nil {
		t.Fatalf("delete own: %v", err)
	}
	if _, err := gdb.GetSavedSearch(orgA.ID, own.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("deleted row still readable: %v", err)
	}
}

func TestSavedSearchAuditDetailsRedacted(t *testing.T) {
	search := &SavedSearch{Name: "mine", Shared: true, Query: "from=secret@example.com&status=INBOX"}
	details := SavedSearchAuditDetails(search)
	body := string(details)
	if strings.Contains(body, "secret@example.com") {
		t.Fatalf("audit details leak the raw filter value: %s", body)
	}
	var payload struct {
		Name        string   `json:"name"`
		Shared      bool     `json:"shared"`
		Filters     []string `json:"filters"`
		QuerySHA256 string   `json:"query_sha256"`
	}
	if err := json.Unmarshal(details, &payload); err != nil {
		t.Fatalf("decode details: %v", err)
	}
	if payload.Name != "mine" || !payload.Shared {
		t.Errorf("details = %+v, want name/shared preserved", payload)
	}
	if strings.Join(payload.Filters, ",") != "from,status" {
		t.Errorf("filters = %v, want [from status]", payload.Filters)
	}
	if len(payload.QuerySHA256) != 64 {
		t.Errorf("query_sha256 = %q, want a sha256 hex digest", payload.QuerySHA256)
	}
}
