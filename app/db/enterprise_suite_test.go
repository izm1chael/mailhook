package db

import (
	"errors"
	"sync"
	"testing"

	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func TestEnsureBootstrapAdminPreservesDisabledAndRotatesPassword(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}

	firstHash := "$2a$04$firsthashvalue"
	user, err := gdb.EnsureBootstrapAdmin(org.ID, "admin", firstHash)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// A deliberately disabled administrator must stay disabled across restarts.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&User{}).Where("id = ?", user.ID).Update("disabled", true).Error
	}); err != nil {
		t.Fatalf("disable admin: %v", err)
	}
	if _, err := gdb.EnsureBootstrapAdmin(org.ID, "admin", firstHash); err != nil {
		t.Fatalf("bootstrap after disable: %v", err)
	}
	var got User
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !got.Disabled {
		t.Fatal("bootstrap admin was silently re-enabled")
	}

	// A changed bootstrap password hash is a rotation and must be applied.
	secondHash := "$2a$04$secondhashvalue"
	if _, err := gdb.EnsureBootstrapAdmin(org.ID, "admin", secondHash); err != nil {
		t.Fatalf("bootstrap rotation: %v", err)
	}
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload after rotation: %v", err)
	}
	if got.PasswordHash != secondHash {
		t.Errorf("password hash = %q, want rotated hash", got.PasswordHash)
	}
	if got.PasswordChangedAt == nil {
		t.Error("password_changed_at not set on rotation")
	}
	if !got.Disabled {
		t.Error("password rotation re-enabled a disabled admin")
	}
}

func TestFindEnabledUserOrganizationScoped(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org1, err := gdb.EnsureOrganization("one", "One")
	if err != nil {
		t.Fatalf("org1: %v", err)
	}
	org2, err := gdb.EnsureOrganization("two", "Two")
	if err != nil {
		t.Fatalf("org2: %v", err)
	}
	user1 := &User{OrganizationID: org1.ID, Username: "shared", PasswordHash: "hash", Role: RoleViewer}
	user2 := &User{OrganizationID: org2.ID, Username: "shared", PasswordHash: "hash", Role: RoleViewer}
	if err := gdb.SaveUser(user1); err != nil {
		t.Fatalf("save user1: %v", err)
	}
	if err := gdb.SaveUser(user2); err != nil {
		t.Fatalf("save user2: %v", err)
	}

	got, err := gdb.FindEnabledUser(org2.ID, "shared")
	if err != nil {
		t.Fatalf("find scoped: %v", err)
	}
	if got.ID != user2.ID {
		t.Errorf("scoped lookup returned user %d, want %d", got.ID, user2.ID)
	}

	// orgID 0 is the login lookup: an ambiguous username must be rejected
	// rather than silently authenticating against the lowest id.
	if got, err := gdb.FindEnabledUser(0, "shared"); !errors.Is(err, ErrAmbiguousUsername) {
		t.Errorf("unscoped lookup = %+v, %v; want ErrAmbiguousUsername", got, err)
	}

	// Disabling the user in one org must not affect the other org's lookup.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&User{}).Where("id = ?", user2.ID).Update("disabled", true).Error
	}); err != nil {
		t.Fatalf("disable user2: %v", err)
	}
	if _, err := gdb.FindEnabledUser(org2.ID, "shared"); err == nil {
		t.Error("expected not-found for disabled user in org2")
	}
	if got, err := gdb.FindEnabledUser(org1.ID, "shared"); err != nil || got.ID != user1.ID {
		t.Errorf("org1 lookup = %+v, %v; want user %d", got, err, user1.ID)
	}

}

func TestPolicyAssignmentVisibilityDisableAndPrecedence(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	otherOrg, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	connector := Connector{OrganizationID: org.ID, Provider: "imap", Name: "primary", Mode: "legacy", Enabled: true, Status: "active"}
	if err := gdb.Create(&connector).Error; err != nil {
		t.Fatalf("connector: %v", err)
	}
	mailbox := ManagedMailbox{OrganizationID: org.ID, ConnectorID: connector.ID, ExternalID: "inbox", Address: "alice@example.com", Enabled: true}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("mailbox: %v", err)
	}
	rules := datatypesRules()
	create := func(name string, assignment PolicyAssignment) PolicyAssignment {
		t.Helper()
		if err := gdb.CreatePolicyVersion(&PolicySet{OrganizationID: org.ID, Name: name, Mode: PolicyModeMonitor, Enabled: true, Priority: 100, Rules: rules}, &assignment); err != nil {
			t.Fatalf("create policy %q: %v", name, err)
		}
		return assignment
	}

	// An old mailbox-scoped version shadows a newer organization-wide version.
	mailboxAssignment := create("Mailbox Policy", PolicyAssignment{OrganizationID: org.ID, Enabled: true, MailboxID: mailbox.ID})
	create("Org Policy", PolicyAssignment{OrganizationID: org.ID, Enabled: true})
	newerOrgAssignment := create("Org Policy", PolicyAssignment{OrganizationID: org.ID, Enabled: true})

	resolved, err := gdb.ResolvePolicy(org.ID, connector.ID, mailbox.ID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved == nil || resolved.Name != "Mailbox Policy" {
		t.Fatalf("resolved = %+v, want the mailbox-scoped policy", resolved)
	}

	assignments, err := gdb.ListPolicyAssignments(org.ID)
	if err != nil {
		t.Fatalf("list assignments: %v", err)
	}
	if len(assignments) != 3 {
		t.Fatalf("assignments = %d, want 3", len(assignments))
	}
	if got, err := gdb.ListPolicyAssignments(otherOrg.ID); err != nil || len(got) != 0 {
		t.Errorf("other org assignments = %v, %v; want empty", got, err)
	}

	// Disabling the stale assignment exposes the newer organization-wide one.
	if err := gdb.SetPolicyAssignmentEnabled(org.ID, mailboxAssignment.ID, false); err != nil {
		t.Fatalf("disable assignment: %v", err)
	}
	resolved, err = gdb.ResolvePolicy(org.ID, connector.ID, mailbox.ID)
	if err != nil {
		t.Fatalf("resolve after disable: %v", err)
	}
	if resolved == nil || resolved.ID != newerOrgAssignment.PolicySetID {
		t.Fatalf("resolved = %+v, want newest org-wide policy set %d", resolved, newerOrgAssignment.PolicySetID)
	}

	// Assignments are organization-scoped: another org cannot disable them.
	if err := gdb.SetPolicyAssignmentEnabled(otherOrg.ID, mailboxAssignment.ID, true); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("cross-org disable error = %v, want gorm.ErrRecordNotFound", err)
	}
	if err := gdb.SetPolicyAssignmentEnabled(org.ID, 99999, false); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("missing assignment error = %v, want gorm.ErrRecordNotFound", err)
	}
}

func datatypesRules() datatypes.JSON {
	return datatypes.JSON([]byte(`{"schema_version":1,"rules":[]}`))
}

func TestValidatePolicyScope(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	otherOrg, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	connector := Connector{OrganizationID: org.ID, Provider: "imap", Name: "primary", Enabled: true}
	if err := gdb.Create(&connector).Error; err != nil {
		t.Fatalf("connector: %v", err)
	}
	secondConnector := Connector{OrganizationID: org.ID, Provider: "imap", Name: "secondary", Enabled: true}
	if err := gdb.Create(&secondConnector).Error; err != nil {
		t.Fatalf("second connector: %v", err)
	}
	otherConnector := Connector{OrganizationID: otherOrg.ID, Provider: "imap", Name: "foreign", Enabled: true}
	if err := gdb.Create(&otherConnector).Error; err != nil {
		t.Fatalf("other connector: %v", err)
	}
	mailbox := ManagedMailbox{OrganizationID: org.ID, ConnectorID: connector.ID, ExternalID: "inbox", Address: "alice@example.com", Enabled: true}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("mailbox: %v", err)
	}

	valid := []struct {
		name               string
		connector, mailbox uint
	}{
		{"org wide", 0, 0},
		{"connector", connector.ID, 0},
		{"mailbox", 0, mailbox.ID},
		{"connector and mailbox", connector.ID, mailbox.ID},
	}
	for _, tc := range valid {
		if err := gdb.ValidatePolicyScope(org.ID, tc.connector, tc.mailbox); err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
	}
	invalid := []struct {
		name                    string
		org, connector, mailbox uint
	}{
		{"missing organization", 0, 0, 0},
		{"foreign connector", org.ID, otherConnector.ID, 0},
		{"missing connector", org.ID, 99999, 0},
		{"foreign mailbox", otherOrg.ID, 0, mailbox.ID},
		{"mailbox under another connector", org.ID, secondConnector.ID, mailbox.ID},
	}
	for _, tc := range invalid {
		if err := gdb.ValidatePolicyScope(tc.org, tc.connector, tc.mailbox); err == nil {
			t.Errorf("%s: expected an error", tc.name)
		}
	}
}

func TestSaveUserGuardedKeepsLastAdministrator(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	adminA := &User{OrganizationID: org.ID, Username: "admin-a", PasswordHash: "hash", Role: RoleAdmin}
	adminB := &User{OrganizationID: org.ID, Username: "admin-b", PasswordHash: "hash", Role: RoleAdmin}
	for _, user := range []*User{adminA, adminB} {
		if err := gdb.SaveUser(user); err != nil {
			t.Fatalf("save %s: %v", user.Username, err)
		}
	}

	adminA.Role = RoleViewer
	if err := gdb.SaveUserGuarded(adminA); err != nil {
		t.Fatalf("demote first admin: %v", err)
	}
	adminB.Role = RoleViewer
	if err := gdb.SaveUserGuarded(adminB); !errors.Is(err, ErrLastAdministrator) {
		t.Fatalf("demote last admin error = %v, want ErrLastAdministrator", err)
	}
	var reloaded User
	if err := gdb.First(&reloaded, adminB.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Role != RoleAdmin {
		t.Errorf("last admin role = %q, want unchanged %q", reloaded.Role, RoleAdmin)
	}

	// Concurrent demotions are serialized: exactly one may win.
	if err := gdb.Model(&User{}).Where("id IN ?", []uint{adminA.ID, adminB.ID}).Update("role", RoleAdmin).Error; err != nil {
		t.Fatalf("restore admins: %v", err)
	}
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, id := range []uint{adminA.ID, adminB.ID} {
		var user User
		if err := gdb.First(&user, id).Error; err != nil {
			t.Fatalf("load admin %d: %v", id, err)
		}
		user.Role = RoleViewer
		wg.Add(1)
		go func(user User) {
			defer wg.Done()
			errs <- gdb.SaveUserGuarded(&user)
		}(user)
	}
	wg.Wait()
	close(errs)
	var blocked, succeeded int
	for err := range errs {
		switch {
		case errors.Is(err, ErrLastAdministrator):
			blocked++
		case err == nil:
			succeeded++
		default:
			t.Fatalf("unexpected concurrent error: %v", err)
		}
	}
	if blocked != 1 || succeeded != 1 {
		t.Errorf("concurrent demotions: %d blocked, %d succeeded; want exactly one of each", blocked, succeeded)
	}
}

func TestListDetectionFeedback(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	otherOrg, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	for i, disposition := range []string{"true_positive", "false_positive", "benign"} {
		entry := DetectionFeedback{OrganizationID: org.ID, ScanID: uint(i + 1), Disposition: disposition, Note: disposition}
		if err := gdb.Create(&entry).Error; err != nil {
			t.Fatalf("create feedback: %v", err)
		}
	}
	foreign := DetectionFeedback{OrganizationID: otherOrg.ID, ScanID: 9, Disposition: "benign"}
	if err := gdb.Create(&foreign).Error; err != nil {
		t.Fatalf("create foreign feedback: %v", err)
	}

	entries, err := gdb.ListDetectionFeedback(org.ID, 2)
	if err != nil {
		t.Fatalf("list feedback: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("feedback = %d rows, want 2", len(entries))
	}
	if entries[0].Disposition != "benign" || entries[1].Disposition != "false_positive" {
		t.Errorf("feedback order = %q, %q; want newest first", entries[0].Disposition, entries[1].Disposition)
	}
	for _, entry := range entries {
		if entry.OrganizationID != org.ID {
			t.Errorf("feedback leaked from organization %d", entry.OrganizationID)
		}
	}
}
