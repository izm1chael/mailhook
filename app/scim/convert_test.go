package scim

import (
	"fmt"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

func TestUserFromDBRoundTrip(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updated := created.Add(time.Hour)
	user := db.User{
		ID: 7, OrganizationID: 1, Username: "alice@example.com", DisplayName: "Alice",
		Email: "alice@example.com", ExternalID: "ext-7", Role: db.RoleAnalyst,
		Disabled: true, CreatedAt: created, UpdatedAt: updated,
	}
	got := UserFromDB(user, "https://mail.example/scim/v2")
	if got.ID != "7" || got.UserName != "alice@example.com" || got.ExternalID != "ext-7" {
		t.Fatalf("identity = %+v", got)
	}
	if got.Active == nil || *got.Active {
		t.Errorf("Active = %v, want false for a disabled user", got.Active)
	}
	if len(got.Emails) != 1 || got.Emails[0].Value != "alice@example.com" || !got.Emails[0].Primary {
		t.Errorf("Emails = %+v", got.Emails)
	}
	if len(got.Roles) != 1 || got.Roles[0].Value != db.RoleAnalyst {
		t.Errorf("Roles = %+v", got.Roles)
	}
	if got.Name == nil || got.Name.Formatted != "Alice" {
		t.Errorf("Name = %+v", got.Name)
	}
	if got.Meta == nil || got.Meta.Location != "https://mail.example/scim/v2/Users/7" {
		t.Errorf("Meta = %+v", got.Meta)
	}
	if want := UserETag(user); got.Meta.Version != want {
		t.Errorf("Meta.Version = %q, want %q", got.Meta.Version, want)
	}
	if got.Meta.LastModified != updated.Format(time.RFC3339) {
		t.Errorf("LastModified = %q", got.Meta.LastModified)
	}
}

func TestUserETagFormat(t *testing.T) {
	updated := time.Unix(1700000000, 123)
	user := db.User{ID: 3, UpdatedAt: updated}
	want := fmt.Sprintf(`W/"u3-%d"`, updated.UnixNano())
	if got := UserETag(user); got != want {
		t.Errorf("UserETag = %q, want %q", got, want)
	}
	group := db.SCIMGroup{ID: 4, UpdatedAt: updated}
	if got := GroupETag(group); got != fmt.Sprintf(`W/"g4-%d"`, updated.UnixNano()) {
		t.Errorf("GroupETag = %q", got)
	}
}

func TestDisplayNamePrecedence(t *testing.T) {
	cases := []struct {
		user User
		want string
	}{
		{User{UserName: "u"}, "u"},
		{User{UserName: "u", DisplayName: "Display"}, "Display"},
		{User{UserName: "u", Name: &Name{Formatted: "Formatted"}}, "Formatted"},
		{User{UserName: "u", Name: &Name{GivenName: "Ada", FamilyName: "Lovelace"}}, "Ada Lovelace"},
		{User{UserName: "u", DisplayName: "Display", Name: &Name{Formatted: "Formatted"}}, "Display"},
	}
	for _, tc := range cases {
		if got := DisplayName(tc.user); got != tc.want {
			t.Errorf("DisplayName(%+v) = %q, want %q", tc.user, got, tc.want)
		}
	}
}

func TestPrimaryEmail(t *testing.T) {
	emails := []Email{
		{Value: "home@example.com", Type: "home"},
		{Value: "work@example.com", Type: "work"},
		{Value: "primary@example.com", Type: "other", Primary: true},
	}
	if got := PrimaryEmail(emails); got != "primary@example.com" {
		t.Errorf("PrimaryEmail = %q, want the primary address", got)
	}
	if got := PrimaryEmail(emails[:2]); got != "work@example.com" {
		t.Errorf("PrimaryEmail = %q, want the work address", got)
	}
	if got := PrimaryEmail([]Email{{Value: "only@example.com"}}); got != "only@example.com" {
		t.Errorf("PrimaryEmail = %q, want the first address", got)
	}
	if got := PrimaryEmail(nil); got != "" {
		t.Errorf("PrimaryEmail(nil) = %q", got)
	}
}

func TestActiveDefaultsTrue(t *testing.T) {
	if !Active(User{}) {
		t.Error("absent active must default to true")
	}
	falseValue := false
	if Active(User{Active: &falseValue}) {
		t.Error("explicit false must stay false")
	}
}

func TestGroupFromDB(t *testing.T) {
	group := db.SCIMGroup{ID: 9, ExternalID: "g-9", DisplayName: "Engineering", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	got := GroupFromDB(group, []Member{{Value: "1", Display: "alice"}}, "")
	if got.ID != "9" || got.DisplayName != "Engineering" || got.ExternalID != "g-9" {
		t.Fatalf("group = %+v", got)
	}
	if len(got.Members) != 1 || got.Members[0].Display != "alice" {
		t.Errorf("members = %+v", got.Members)
	}
	if got.Meta == nil || got.Meta.Location != "/Groups/9" {
		t.Errorf("meta = %+v", got.Meta)
	}
	empty := GroupFromDB(group, nil, "")
	if empty.Members == nil {
		t.Error("members must serialize as [] not null")
	}
}

func TestApplyUser(t *testing.T) {
	user := db.User{
		Username: "old", ExternalID: "keep-me", Email: "old@example.com",
		DisplayName: "Old Name", Role: db.RoleViewer,
	}
	// Partial application (adoption) touches only attributes present.
	ApplyUser(&user, User{UserName: " new ", Active: boolPtr(false)}, false)
	if user.Username != "new" {
		t.Errorf("username = %q, want trimmed new", user.Username)
	}
	if user.ExternalID != "keep-me" || user.Email != "old@example.com" || user.DisplayName != "Old Name" {
		t.Errorf("partial apply overwrote absent attributes: %+v", user)
	}
	if !user.Disabled {
		t.Error("active=false did not set disabled")
	}

	// Full replacement clears absent writable attributes.
	ApplyUser(&user, User{UserName: "full", Active: boolPtr(true)}, true)
	if user.ExternalID != "" || user.Email != "" {
		t.Errorf("full apply did not clear attributes: %+v", user)
	}
	if user.DisplayName != "full" {
		t.Errorf("display name = %q, want the userName fallback", user.DisplayName)
	}
	if user.Disabled {
		t.Error("active=true did not clear disabled")
	}
	if user.Role != db.RoleViewer {
		t.Errorf("role = %q, ApplyUser must never change it", user.Role)
	}
}

func TestNewErrorWhitelist(t *testing.T) {
	err := NewError(409, "uniqueness", "dup")
	if err.Status != "409" || err.ScimType != "uniqueness" || len(err.Schemas) != 1 {
		t.Errorf("error = %+v", err)
	}
	err = NewError(400, "made-up-type", "bad")
	if err.ScimType != "" {
		t.Errorf("unknown scimType was kept: %q", err.ScimType)
	}
}
