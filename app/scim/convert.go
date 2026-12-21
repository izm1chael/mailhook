package scim

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
)

// SCIMNoPasswordHash marks a provisioned user that has no local password. It is
// deliberately not a valid password hash, so password login always fails until
// an administrator sets one.
const SCIMNoPasswordHash = "!scim-no-password"

// UserETag is the weak entity tag of a user resource:
// W/"u<id>-<unixnano>". UpdatedAt changes on every real write, so an
// If-Match against a stale tag fails with 412.
func UserETag(user db.User) string {
	return fmt.Sprintf(`W/"u%d-%d"`, user.ID, user.UpdatedAt.UnixNano())
}

// GroupETag is the weak entity tag of a group resource: W/"g<id>-<unixnano>".
func GroupETag(group db.SCIMGroup) string {
	return fmt.Sprintf(`W/"g%d-%d"`, group.ID, group.UpdatedAt.UnixNano())
}

func meta(version, resourceType, location string, created, updated time.Time) *Meta {
	m := &Meta{ResourceType: resourceType, Version: version, Location: location}
	if !created.IsZero() {
		m.Created = created.UTC().Format(time.RFC3339)
	}
	if !updated.IsZero() {
		m.LastModified = updated.UTC().Format(time.RFC3339)
	}
	return m
}

func resourceLocation(baseURL, resourceType, id string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return "/" + resourceType + "/" + id
	}
	return base + "/" + resourceType + "/" + id
}

// UserFromDB converts a stored user into its SCIM representation. It is the
// canonical wire form used by list, get, create and update responses.
func UserFromDB(user db.User, baseURL string) User {
	id := strconv.FormatUint(uint64(user.ID), 10)
	out := User{
		Schemas:     []string{SchemaUser},
		ID:          id,
		ExternalID:  user.ExternalID,
		UserName:    user.Username,
		DisplayName: user.DisplayName,
		Active:      boolPtr(!user.Disabled),
		Meta:        meta(UserETag(user), "User", resourceLocation(baseURL, "Users", id), user.CreatedAt, user.UpdatedAt),
	}
	if user.DisplayName != "" {
		out.Name = &Name{Formatted: user.DisplayName}
	}
	if user.Email != "" {
		out.Emails = []Email{{Value: user.Email, Type: "work", Primary: true}}
	}
	if user.Role != "" {
		out.Roles = []Role{{Value: user.Role, Primary: true}}
	}
	return out
}

// GroupFromDB converts a stored group plus its resolved member list into its
// SCIM representation.
func GroupFromDB(group db.SCIMGroup, members []Member, baseURL string) Group {
	id := strconv.FormatUint(uint64(group.ID), 10)
	if members == nil {
		members = []Member{}
	}
	return Group{
		Schemas:     []string{SchemaGroup},
		ID:          id,
		ExternalID:  group.ExternalID,
		DisplayName: group.DisplayName,
		Members:     members,
		Meta:        meta(GroupETag(group), "Group", resourceLocation(baseURL, "Groups", id), group.CreatedAt, group.UpdatedAt),
	}
}

// DisplayName resolves the display-name precedence for a SCIM user payload:
// displayName, then name.formatted, then givenName + familyName, then userName.
func DisplayName(user User) string {
	if v := strings.TrimSpace(user.DisplayName); v != "" {
		return v
	}
	if user.Name != nil {
		if v := strings.TrimSpace(user.Name.Formatted); v != "" {
			return v
		}
		combined := strings.TrimSpace(strings.TrimSpace(user.Name.GivenName) + " " + strings.TrimSpace(user.Name.FamilyName))
		if combined != "" {
			return combined
		}
	}
	return strings.TrimSpace(user.UserName)
}

// PrimaryEmail picks the address MailHook stores on the user row: the primary
// email, else the first work email, else the first email.
func PrimaryEmail(emails []Email) string {
	var work, first string
	for _, email := range emails {
		value := strings.TrimSpace(email.Value)
		if value == "" {
			continue
		}
		if first == "" {
			first = value
		}
		if email.Primary {
			return value
		}
		if work == "" && strings.EqualFold(email.Type, "work") {
			work = value
		}
	}
	if work != "" {
		return work
	}
	return first
}

// Active reports the effective active flag: SCIM defaults it to true when the
// attribute is absent.
func Active(user User) bool {
	if user.Active == nil {
		return true
	}
	return *user.Active
}

// ApplyUser copies the writable SCIM attributes onto user. When full is true
// every writable attribute is replaced (PUT); otherwise only attributes present
// in the payload are touched (POST adoption). Identity fields (id, password
// hash, organization) are never modified.
func ApplyUser(user *db.User, payload User, full bool) {
	user.Username = strings.TrimSpace(payload.UserName)
	if external := strings.TrimSpace(payload.ExternalID); full || external != "" {
		user.ExternalID = external
	}
	if display, ok := PayloadDisplayName(payload); ok {
		user.DisplayName = display
	} else if full {
		user.DisplayName = DisplayName(payload)
	}
	if email := PrimaryEmail(payload.Emails); email != "" {
		user.Email = email
	} else if full {
		user.Email = ""
	}
	user.Disabled = !Active(payload)
}

// PayloadDisplayName reports the display name derived from explicit name
// attributes, if the payload carries any.
func PayloadDisplayName(payload User) (string, bool) {
	if strings.TrimSpace(payload.DisplayName) != "" {
		return strings.TrimSpace(payload.DisplayName), true
	}
	if payload.Name != nil {
		if name := DisplayName(payload); name != "" {
			return name, true
		}
	}
	return "", false
}

// RoleValues returns the role values in a payload, in order.
func RoleValues(roles []Role) []string {
	out := make([]string, 0, len(roles))
	for _, role := range roles {
		if v := strings.TrimSpace(role.Value); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func boolPtr(v bool) *bool { return &v }
