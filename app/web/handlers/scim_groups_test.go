package handlers

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scim"
)

func (e *scimTestEnv) createGroup(payload map[string]any) scim.Group {
	e.t.Helper()
	rec := e.do(http.MethodPost, "/Groups", payload)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create group status = %d: %s", rec.Code, rec.Body.String())
	}
	return decodeSCIM[scim.Group](e.t, rec)
}

func groupPath(id string) string { return "/Groups/" + id }

func (e *scimTestEnv) loadUserRole(id string) string {
	e.t.Helper()
	return e.loadUser(id).Role
}

func TestSCIMGroupCRUD(t *testing.T) {
	env := newSCIMTestEnv(t)
	one := env.createUser(map[string]any{"userName": "one@example.com"})
	two := env.createUser(map[string]any{"userName": "two@example.com"})

	group := env.createGroup(map[string]any{
		"displayName": "Engineering",
		"externalId":  "group-ext-1",
		"members":     []map[string]any{{"value": one.ID, "type": "User"}},
	})
	if group.ID == "" || group.DisplayName != "Engineering" || len(group.Members) != 1 || group.Members[0].Display != "one@example.com" {
		t.Fatalf("group = %+v", group)
	}
	getRec := env.do(http.MethodGet, groupPath(group.ID), nil)
	if getRec.Code != http.StatusOK || getRec.Header().Get("ETag") == "" {
		t.Fatalf("get group status = %d etag = %q", getRec.Code, getRec.Header().Get("ETag"))
	}
	etag := getRec.Header().Get("ETag")

	// externalId is unique per organization.
	rec := env.do(http.MethodPost, "/Groups", map[string]any{"displayName": "Duplicate", "externalId": "group-ext-1"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate externalId status = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Filters: displayName case-insensitive, externalId exact.
	for _, tc := range []struct {
		filter string
		want   int
	}{
		{`displayName eq "engineering"`, 1},
		{`externalId eq "group-ext-1"`, 1},
		{`externalId eq "GROUP-EXT-1"`, 0},
		{`id eq ` + group.ID, 1},
		{`displayName eq "nope"`, 0},
	} {
		listRec := env.do(http.MethodGet, "/Groups?filter="+queryEscape(tc.filter), nil)
		if listRec.Code != http.StatusOK {
			t.Fatalf("filter %q status = %d: %s", tc.filter, listRec.Code, listRec.Body.String())
		}
		list := decodeSCIM[struct {
			TotalResults int `json:"totalResults"`
		}](t, listRec)
		if list.TotalResults != tc.want {
			t.Errorf("filter %q total = %d, want %d", tc.filter, list.TotalResults, tc.want)
		}
	}

	// PUT replaces displayName, externalId and members.
	rec = env.do(http.MethodPut, groupPath(group.ID), map[string]any{
		"displayName": "Engineering Renamed",
		"externalId":  "group-ext-2",
		"members":     []map[string]any{{"value": two.ID}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put group status = %d: %s", rec.Code, rec.Body.String())
	}
	updated := decodeSCIM[scim.Group](t, rec)
	if updated.DisplayName != "Engineering Renamed" || updated.ExternalID != "group-ext-2" ||
		len(updated.Members) != 1 || updated.Members[0].Value != two.ID {
		t.Fatalf("updated group = %+v", updated)
	}

	// Stale If-Match is a 412.
	rec = env.do(http.MethodPut, groupPath(group.ID), map[string]any{"displayName": "Nope"}, "If-Match", etag)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match status = %d, want 412: %s", rec.Code, rec.Body.String())
	}

	// PATCH displayName, add a member, then remove it by value filter.
	rec = env.do(http.MethodPatch, groupPath(group.ID), map[string]any{
		"Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "Patched"},
			{"op": "add", "path": "members", "value": []map[string]any{{"value": one.ID}}},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch group status = %d: %s", rec.Code, rec.Body.String())
	}
	patched := decodeSCIM[scim.Group](t, rec)
	if patched.DisplayName != "Patched" || len(patched.Members) != 2 {
		t.Fatalf("patched group = %+v", patched)
	}
	rec = env.do(http.MethodPatch, groupPath(group.ID), map[string]any{
		"Operations": []map[string]any{{"op": "remove", "path": `members[value eq "` + one.ID + `"]`}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("remove member status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := decodeSCIM[scim.Group](t, rec); len(got.Members) != 1 || got.Members[0].Value != two.ID {
		t.Fatalf("members after remove = %+v", got.Members)
	}

	// Unknown members are invalid values, never cross-organization links.
	rec = env.do(http.MethodPatch, groupPath(group.ID), map[string]any{
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]any{{"value": "999999"}}}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown member status = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// DELETE removes the group; a second one is a 404.
	if rec := env.do(http.MethodDelete, groupPath(group.ID), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d: %s", rec.Code, rec.Body.String())
	}
	var count int64
	env.gdb.Model(&db.SCIMGroupMember{}).Where("group_id = ?", group.ID).Count(&count)
	if count != 0 {
		t.Errorf("memberships survived the group delete: %d", count)
	}
	if rec := env.do(http.MethodGet, groupPath(group.ID), nil); rec.Code != http.StatusNotFound {
		t.Errorf("get deleted group status = %d, want 404", rec.Code)
	}
}

func TestSCIMGroupRoleMapping(t *testing.T) {
	env := newSCIMTestEnv(t, func(c *config.Config) {
		c.SCIMGroupRoleMap = map[string]string{"Engineering": db.RoleAdmin, "Viewers": db.RoleViewer}
	})
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	member := env.createUser(map[string]any{"userName": "mapped@example.com"})
	if member.Roles[0].Value != db.RoleViewer {
		t.Fatalf("new user role = %q, want viewer", member.Roles[0].Value)
	}

	engineering := env.createGroup(map[string]any{
		"displayName": "Engineering",
		"members":     []map[string]any{{"value": member.ID}},
	})
	if got := env.loadUserRole(member.ID); got != db.RoleAdmin {
		t.Fatalf("role after joining Engineering = %q, want admin", got)
	}

	// A second, lower-privilege group must not lower the mapped role: the
	// highest privilege wins.
	viewers := env.createGroup(map[string]any{
		"displayName": "Viewers",
		"members":     []map[string]any{{"value": member.ID}},
	})
	if got := env.loadUserRole(member.ID); got != db.RoleAdmin {
		t.Fatalf("role with two groups = %q, want admin", got)
	}

	// Leaving the higher group falls back to the remaining mapping.
	env.do(http.MethodDelete, groupPath(engineering.ID), nil)
	if got := env.loadUserRole(member.ID); got != db.RoleViewer {
		t.Fatalf("role after leaving Engineering = %q, want viewer", got)
	}

	// Renaming a group re-evaluates the map for its members.
	if rec := env.do(http.MethodPatch, groupPath(viewers.ID), map[string]any{
		"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "Engineering"}},
	}); rec.Code != http.StatusOK {
		t.Fatalf("rename group status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := env.loadUserRole(member.ID); got != db.RoleAdmin {
		t.Fatalf("role after group rename = %q, want admin", got)
	}

	if env.countAudit(ActionSCIMUserRoleChanged) < 3 {
		t.Errorf("role-change audit rows = %d, want at least 3", env.countAudit(ActionSCIMUserRoleChanged))
	}
}

func TestSCIMGroupDefaultRole(t *testing.T) {
	env := newSCIMTestEnv(t, func(c *config.Config) {
		c.SCIMGroupRoleMap = map[string]string{"Temporary": db.RoleAnalyst}
		c.SCIMDefaultRole = db.RoleAuditor
	})
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	member := env.createUser(map[string]any{"userName": "default@example.com"})

	group := env.createGroup(map[string]any{
		"displayName": "Temporary",
		"members":     []map[string]any{{"value": member.ID}},
	})
	if got := env.loadUserRole(member.ID); got != db.RoleAnalyst {
		t.Fatalf("mapped role = %q, want analyst", got)
	}
	// With no mapping left, the configured default applies.
	env.do(http.MethodDelete, groupPath(group.ID), nil)
	if got := env.loadUserRole(member.ID); got != db.RoleAuditor {
		t.Fatalf("default role = %q, want auditor", got)
	}
}

func TestSCIMGroupRoleChangeRevokesSessions(t *testing.T) {
	env := newSCIMTestEnv(t, func(c *config.Config) {
		c.SCIMGroupRoleMap = map[string]string{"Admins": db.RoleAdmin}
	})
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	member := env.createUser(map[string]any{"userName": "promote@example.com"})
	var stored db.User
	if err := env.gdb.First(&stored, member.ID).Error; err != nil {
		t.Fatalf("load: %v", err)
	}
	token := env.sessions.CreateUser(stored.ID, stored.OrganizationID, stored.Username, stored.Role, "127.0.0.1")

	env.createGroup(map[string]any{
		"displayName": "Admins",
		"members":     []map[string]any{{"value": member.ID}},
	})
	if _, ok := env.sessions.Get(token); ok {
		t.Error("a group-driven role change must revoke sessions after commit")
	}
}

func TestSCIMGroupSkipsLastAdmin(t *testing.T) {
	env := newSCIMTestEnv(t, func(c *config.Config) {
		c.SCIMGroupRoleMap = map[string]string{"Downgrade": db.RoleViewer}
	})
	solo := env.seedLocalUser("solo-admin@example.com", "hash", db.RoleAdmin)
	id := itoaUint(solo.ID)

	rec := env.do(http.MethodPost, "/Groups", map[string]any{
		"displayName": "Downgrade",
		"members":     []map[string]any{{"value": id}},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := env.loadUserRole(id); got != db.RoleAdmin {
		t.Fatalf("solo admin role = %q, want it preserved", got)
	}
	if env.countAudit(ActionSCIMRoleSkipAdmin) != 1 {
		t.Errorf("skip audit rows = %d, want 1", env.countAudit(ActionSCIMRoleSkipAdmin))
	}
}

func queryEscape(raw string) string { return url.QueryEscape(raw) }

func itoaUint(n uint) string { return strconv.FormatUint(uint64(n), 10) }
