package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scim"
)

// SCIM audit actions for user provisioning (see db.EnterpriseAuditLog).
const (
	ActionSCIMUserCreated     = "SCIM_USER_CREATED"
	ActionSCIMUserAdopted     = "SCIM_USER_ADOPTED"
	ActionSCIMUserUpdated     = "SCIM_USER_UPDATED"
	ActionSCIMUserDisabled    = "SCIM_USER_DISABLED"
	ActionSCIMUserEnabled     = "SCIM_USER_ENABLED"
	ActionSCIMUserRoleChanged = "SCIM_USER_ROLE_CHANGED"
	ActionSCIMRoleSkipAdmin   = "SCIM_ROLE_SKIP_LAST_ADMIN"
	ActionSCIMGroupCreated    = "SCIM_GROUP_CREATED"
	ActionSCIMGroupUpdated    = "SCIM_GROUP_UPDATED"
	ActionSCIMGroupDeleted    = "SCIM_GROUP_DELETED"
	ActionSCIMTokenCreated    = "SCIM_TOKEN_CREATED" // #nosec G101 -- audit action name, not a credential
	ActionSCIMTokenRevoked    = "SCIM_TOKEN_REVOKED" // #nosec G101 -- audit action name, not a credential
)

// userFilterAttrs is the whitelist of filterable User attributes. Names are
// lower-case because SCIM attribute names are case-insensitive.
var userFilterAttrs = map[string]scim.AttrKind{
	"username":   scim.AttrCaseInsensitiveString,
	"externalid": scim.AttrString,
	"active":     scim.AttrBool,
	"id":         scim.AttrID,
}

// userSortColumns maps sortBy values to columns.
var userSortColumns = map[string]string{
	"username":   "username",
	"externalid": "external_id",
	"id":         "id",
	"active":     "disabled",
}

// listUsers handles GET /Users.
func (h *SCIMHandler) listUsers(w http.ResponseWriter, r *http.Request) {
	orgID := h.orgID(r)
	filter, err := scim.ParseFilter(r.URL.Query().Get("filter"), userFilterAttrs)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	page, ok := h.parsePagination(w, r)
	if !ok {
		return
	}
	column, direction, ok := h.parseSort(w, r, userSortColumns)
	if !ok {
		return
	}

	base := h.gdb.Model(&db.User{}).Where("organization_id = ?", orgID)
	if filter != nil {
		for _, term := range filter.Terms {
			switch term.Attr {
			case "username":
				base = base.Where("LOWER(username) = ?", strings.ToLower(term.Value))
			case "externalid":
				base = base.Where("external_id = ?", term.Value)
			case "active":
				active, err := term.Bool()
				if err != nil {
					h.writeError(w, http.StatusBadRequest, "invalidFilter", err.Error())
					return
				}
				base = base.Where("disabled = ?", !active)
			case "id":
				id, err := term.Uint()
				if err != nil {
					h.writeError(w, http.StatusBadRequest, "invalidFilter", err.Error())
					return
				}
				base = base.Where("id = ?", id)
			}
		}
	}

	var total int64
	if err := base.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		h.fail(w, err)
		return
	}
	resources := make([]scim.User, 0)
	if page.count > 0 {
		var users []db.User
		order := "username ASC, id ASC"
		if column != "" {
			order = column + " " + direction + ", id ASC"
		}
		if err := base.Session(&gorm.Session{}).Order(order).
			Offset(page.startIndex - 1).Limit(page.count).Find(&users).Error; err != nil {
			h.fail(w, err)
			return
		}
		for _, user := range users {
			resources = append(resources, scim.UserFromDB(user, h.baseURL()))
		}
	}
	h.writeJSON(w, http.StatusOK, scim.NewListResponse(int(total), page.startIndex, resources))
}

// getUser handles GET /Users/{id}.
func (h *SCIMHandler) getUser(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "user not found")
		return
	}
	var user db.User
	if err := h.gdb.Where("organization_id = ? AND id = ?", h.orgID(r), id).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "user not found")
			return
		}
		h.fail(w, err)
		return
	}
	h.writeResource(w, http.StatusOK, scim.UserFromDB(user, h.baseURL()), scim.UserETag(user), "")
}

// createUser handles POST /Users. An existing user matched by externalId or
// (case-insensitively) userName is adopted rather than duplicated, which is how
// an IdP takes over pre-existing local accounts. The password hash is never
// touched by adoption.
func (h *SCIMHandler) createUser(w http.ResponseWriter, r *http.Request) {
	orgID := h.orgID(r)
	var payload scim.User
	if !h.decode(w, r, &payload) {
		return
	}
	payload.UserName = strings.TrimSpace(payload.UserName)
	if payload.UserName == "" {
		h.writeError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}

	var result db.User
	adopted := false
	changed := false
	var old db.User
	err := h.gdb.Write(func(tx *gorm.DB) error {
		existing, err := matchSCIMUser(tx, orgID, payload)
		if err != nil {
			return err
		}
		if existing == nil {
			user := db.User{
				OrganizationID: orgID,
				Username:       payload.UserName,
				ExternalID:     strings.TrimSpace(payload.ExternalID),
				DisplayName:    scim.DisplayName(payload),
				Email:          scim.PrimaryEmail(payload.Emails),
				PasswordHash:   scim.SCIMNoPasswordHash,
				Disabled:       !scim.Active(payload),
			}
			role, err := h.resolveRole(tx, &user, payload.Roles)
			if err != nil {
				return err
			}
			user.Role = role
			if err := checkSCIMUserConflicts(tx, &user); err != nil {
				return err
			}
			if err := tx.Create(&user).Error; err != nil {
				return err
			}
			result = user
			return nil
		}

		adopted = true
		old = *existing
		desired := *existing
		scim.ApplyUser(&desired, payload, false)
		if strings.TrimSpace(payload.ExternalID) == "" {
			desired.ExternalID = existing.ExternalID
		}
		if scim.PrimaryEmail(payload.Emails) == "" {
			desired.Email = existing.Email
		}
		if _, named := scim.PayloadDisplayName(payload); !named {
			desired.DisplayName = existing.DisplayName
		}
		if strings.TrimSpace(desired.PasswordHash) == "" {
			desired.PasswordHash = scim.SCIMNoPasswordHash
		}
		role, err := h.resolveRole(tx, &desired, payload.Roles)
		if err != nil {
			return err
		}
		desired.Role = role
		if err := checkSCIMUserConflicts(tx, &desired); err != nil {
			return err
		}
		changed = userWritableDiff(old, desired)
		if changed {
			if err := h.gdb.SaveUserGuardedTx(tx, &desired); err != nil {
				return err
			}
		}
		result = desired
		return nil
	})
	if err != nil {
		h.fail(w, err)
		return
	}

	if !adopted {
		h.audit(r, ActionSCIMUserCreated, "user", strconv.FormatUint(uint64(result.ID), 10),
			map[string]any{"role": result.Role, "active": !result.Disabled})
	} else if changed {
		h.audit(r, ActionSCIMUserAdopted, "user", strconv.FormatUint(uint64(result.ID), 10),
			map[string]any{"role": result.Role, "active": !result.Disabled, "previous_role": old.Role})
		h.revokeIfIdentityChanged(old, result)
	}
	h.writeResource(w, http.StatusCreated, scim.UserFromDB(result, h.baseURL()), scim.UserETag(result),
		scimUserLocation(h.baseURL(), result.ID))
}

// putUser handles PUT /Users/{id}: a full replacement of the writable
// attributes (userName, externalId, displayName/name, emails, active, roles).
func (h *SCIMHandler) putUser(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "user not found")
		return
	}
	var payload scim.User
	if !h.decode(w, r, &payload) {
		return
	}
	payload.UserName = strings.TrimSpace(payload.UserName)
	if payload.UserName == "" {
		h.writeError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	h.persistUserUpdate(w, r, id, payload)
}

// patchUser handles PATCH /Users/{id}. Users accept replace-only operations;
// the patch is applied to the full current representation and persisted with
// the same logic as PUT.
func (h *SCIMHandler) patchUser(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "user not found")
		return
	}
	var existing db.User
	if err := h.gdb.Where("organization_id = ? AND id = ?", h.orgID(r), id).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "user not found")
			return
		}
		h.fail(w, err)
		return
	}
	etag := scim.UserETag(existing)
	if !ifMatch(r, etag) {
		h.writeError(w, http.StatusPreconditionFailed, "preconditionFailed", "If-Match does not match the current resource version")
		return
	}
	patch, ok := h.decodePatch(w, r)
	if !ok {
		return
	}
	base := scim.UserFromDB(existing, h.baseURL())
	for _, op := range patch.Operations {
		if err := applySCIMUserPatch(&base, op); err != nil {
			h.fail(w, err)
			return
		}
	}
	base.UserName = strings.TrimSpace(base.UserName)
	if base.UserName == "" {
		h.writeError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	h.persistUserUpdate(w, r, id, base)
}

// persistUserUpdate applies a complete SCIM representation to an existing user.
// If-Match is enforced for PUT and PATCH. A write that changes no writable
// attribute keeps the ETag and writes no audit row.
func (h *SCIMHandler) persistUserUpdate(w http.ResponseWriter, r *http.Request, id uint, payload scim.User) {
	orgID := h.orgID(r)
	var existing db.User
	if err := h.gdb.Where("organization_id = ? AND id = ?", orgID, id).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "user not found")
			return
		}
		h.fail(w, err)
		return
	}
	etag := scim.UserETag(existing)
	if !ifMatch(r, etag) {
		h.writeError(w, http.StatusPreconditionFailed, "preconditionFailed", "If-Match does not match the current resource version")
		return
	}

	var result db.User
	changed := false
	err := h.gdb.Write(func(tx *gorm.DB) error {
		desired := existing
		scim.ApplyUser(&desired, payload, true)
		role, err := h.resolveRole(tx, &desired, payload.Roles)
		if err != nil {
			return err
		}
		desired.Role = role
		if err := checkSCIMUserConflicts(tx, &desired); err != nil {
			return err
		}
		changed = userWritableDiff(existing, desired)
		if changed {
			if err := h.gdb.SaveUserGuardedTx(tx, &desired); err != nil {
				return err
			}
		}
		result = desired
		return nil
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	if !changed {
		h.writeResource(w, http.StatusOK, scim.UserFromDB(existing, h.baseURL()), etag, "")
		return
	}

	action := ActionSCIMUserUpdated
	switch {
	case !existing.Disabled && result.Disabled:
		action = ActionSCIMUserDisabled
	case existing.Disabled && !result.Disabled:
		action = ActionSCIMUserEnabled
	case existing.Role != result.Role:
		action = ActionSCIMUserRoleChanged
	}
	details := map[string]any{"role": result.Role, "active": !result.Disabled}
	if existing.Role != result.Role {
		details["previous_role"] = existing.Role
	}
	h.audit(r, action, "user", strconv.FormatUint(uint64(result.ID), 10), details)
	h.revokeIfIdentityChanged(existing, result)
	h.writeResource(w, http.StatusOK, scim.UserFromDB(result, h.baseURL()), scim.UserETag(result), "")
}

// deleteUser handles DELETE /Users/{id}. It deprovisions by disabling the user
// (rows are never deleted so audit history stays attributable) and is
// idempotent: deleting an already-disabled user answers 204 without a new
// audit row. Sessions are revoked only after the transaction commits.
func (h *SCIMHandler) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "user not found")
		return
	}
	var user db.User
	if err := h.gdb.Where("organization_id = ? AND id = ?", h.orgID(r), id).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "user not found")
			return
		}
		h.fail(w, err)
		return
	}
	if user.Disabled {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	disabled := false
	err := h.gdb.Write(func(tx *gorm.DB) error {
		var current db.User
		if err := tx.Where("organization_id = ? AND id = ?", h.orgID(r), id).First(&current).Error; err != nil {
			return err
		}
		if current.Disabled {
			return nil
		}
		current.Disabled = true
		if err := h.gdb.SaveUserGuardedTx(tx, &current); err != nil {
			return err
		}
		disabled = true
		return nil
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	if disabled {
		h.audit(r, ActionSCIMUserDisabled, "user", strconv.FormatUint(uint64(id), 10), map[string]any{"deprovisioned": true})
		if h.sessions != nil {
			h.sessions.DeleteUser(id)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// matchSCIMUser finds a user to adopt: externalId first, then case-insensitive
// userName. Matching two different users is a uniqueness conflict.
func matchSCIMUser(tx *gorm.DB, orgID uint, payload scim.User) (*db.User, error) {
	var byExternal, byName db.User
	externalFound := false
	if external := strings.TrimSpace(payload.ExternalID); external != "" {
		err := tx.Where("organization_id = ? AND external_id = ?", orgID, external).First(&byExternal).Error
		if err == nil {
			externalFound = true
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	nameFound := false
	err := tx.Where("organization_id = ? AND LOWER(username) = ?", orgID, strings.ToLower(payload.UserName)).First(&byName).Error
	if err == nil {
		nameFound = true
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if externalFound && nameFound && byExternal.ID != byName.ID {
		return nil, newSCIMError(http.StatusConflict, "uniqueness",
			"externalId and userName identify different existing users")
	}
	if externalFound {
		return &byExternal, nil
	}
	if nameFound {
		return &byName, nil
	}
	return nil, nil
}

// checkSCIMUserConflicts rejects a write that would collide with another user
// in the same organization on userName (case-insensitive) or externalId.
func checkSCIMUserConflicts(tx *gorm.DB, user *db.User) error {
	var count int64
	if err := tx.Model(&db.User{}).
		Where("organization_id = ? AND id <> ? AND LOWER(username) = ?", user.OrganizationID, user.ID, strings.ToLower(user.Username)).
		Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return newSCIMError(http.StatusConflict, "uniqueness", "userName is already in use")
	}
	if external := strings.TrimSpace(user.ExternalID); external != "" {
		if err := tx.Model(&db.User{}).
			Where("organization_id = ? AND id <> ? AND external_id = ?", user.OrganizationID, user.ID, external).
			Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return newSCIMError(http.StatusConflict, "uniqueness", "externalId is already in use")
		}
	}
	return nil
}

// userWritableDiff reports whether two user rows differ in any writable
// attribute. Password hash and metadata are deliberately excluded.
func userWritableDiff(a, b db.User) bool {
	return a.Username != b.Username ||
		a.ExternalID != b.ExternalID ||
		a.DisplayName != b.DisplayName ||
		a.Email != b.Email ||
		a.Disabled != b.Disabled ||
		a.Role != b.Role
}

// revokeIfIdentityChanged invalidates the user's sessions after a committed
// role or userName change (or deprovision), so stale privileges cannot outlive
// the write that removed them.
func (h *SCIMHandler) revokeIfIdentityChanged(old, updated db.User) {
	if h.sessions == nil {
		return
	}
	if old.Role != updated.Role || old.Username != updated.Username || (!old.Disabled && updated.Disabled) {
		h.sessions.DeleteUser(updated.ID)
	}
}

func scimUserLocation(baseURL string, id uint) string {
	return strings.TrimRight(baseURL, "/") + "/Users/" + strconv.FormatUint(uint64(id), 10)
}

// resolveRole derives a user's role for a payload:
//  1. the highest valid role in roles[];
//  2. else the highest role mapped from the user's groups;
//  3. else the configured default role;
//  4. else the user's current role (viewer for a new user).
func (h *SCIMHandler) resolveRole(tx *gorm.DB, user *db.User, roles []scim.Role) (string, error) {
	if role := highestRole(scim.RoleValues(roles)); role != "" {
		return role, nil
	}
	mapped, err := h.mappedGroupRole(tx, user.ID, user.OrganizationID)
	if err != nil {
		return "", err
	}
	if mapped != "" {
		return mapped, nil
	}
	if h.cfg != nil && h.cfg.SCIMDefaultRole != "" {
		return h.cfg.SCIMDefaultRole, nil
	}
	if user.Role != "" {
		return user.Role, nil
	}
	return db.RoleViewer, nil
}

// mappedGroupRole returns the highest role mapped to any group the user
// belongs to. Both the group displayName and externalId are accepted as map
// keys so IdPs that rotate display names can keep a stable externalId match.
func (h *SCIMHandler) mappedGroupRole(tx *gorm.DB, userID, orgID uint) (string, error) {
	if h.cfg == nil || len(h.cfg.SCIMGroupRoleMap) == 0 || userID == 0 {
		return "", nil
	}
	var groups []db.SCIMGroup
	if err := tx.Model(&db.SCIMGroup{}).
		Joins("JOIN scim_group_members ON scim_group_members.group_id = scim_groups.id").
		Where("scim_group_members.user_id = ? AND scim_groups.organization_id = ?", userID, orgID).
		Find(&groups).Error; err != nil {
		return "", err
	}
	best := ""
	for _, group := range groups {
		role, ok := h.cfg.SCIMGroupRoleMap[group.DisplayName]
		if !ok {
			role, ok = h.cfg.SCIMGroupRoleMap[group.ExternalID]
		}
		if !ok {
			continue
		}
		role = strings.ToLower(strings.TrimSpace(role))
		if !db.ValidRole(role) {
			continue
		}
		if best == "" || roleRankOf(role) > roleRankOf(best) {
			best = role
		}
	}
	return best, nil
}

// applySCIMUserPatch applies one replace-only PATCH operation to base.
func applySCIMUserPatch(base *scim.User, op scim.PatchOperation) error {
	if strings.ToLower(strings.TrimSpace(op.Op)) != scim.PatchReplace {
		return newSCIMError(http.StatusBadRequest, "invalidSyntax", "Users support only replace PATCH operations")
	}
	path, err := scim.ParsePath(op.Path)
	if err != nil {
		return newSCIMError(http.StatusBadRequest, "invalidPath", err.Error())
	}
	if path.Attr == "" {
		attributes, err := op.ObjectValue()
		if err != nil {
			return newSCIMError(http.StatusBadRequest, "invalidSyntax", err.Error())
		}
		for name, raw := range attributes {
			if err := applySCIMUserAttribute(base, strings.ToLower(name), raw); err != nil {
				return err
			}
		}
		return nil
	}

	if path.SubAttr == "" {
		switch path.Attr {
		case "active":
			value, err := op.BoolValue()
			if err != nil {
				return newSCIMError(http.StatusBadRequest, "invalidValue", "active must be a boolean")
			}
			base.Active = &value
			return nil
		case "username", "externalid", "displayname":
			value, err := op.StringValue()
			if err != nil {
				return newSCIMError(http.StatusBadRequest, "invalidValue", path.Attr+" must be a string")
			}
			setSCIMUserString(base, path.Attr, value)
			return nil
		case "name":
			var name scim.Name
			if err := op.DecodeValue(&name); err != nil {
				return newSCIMError(http.StatusBadRequest, "invalidValue", "name must be an object")
			}
			base.Name = &name
			base.DisplayName = ""
			return nil
		case "emails":
			var emails []scim.Email
			if err := op.DecodeValue(&emails); err != nil {
				return newSCIMError(http.StatusBadRequest, "invalidValue", "emails must be an array")
			}
			base.Emails = emails
			return nil
		case "roles":
			var roles []scim.Role
			if err := op.DecodeValue(&roles); err != nil {
				return newSCIMError(http.StatusBadRequest, "invalidValue", "roles must be an array")
			}
			base.Roles = roles
			return nil
		default:
			return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported path "+path.String())
		}
	}

	switch path.Attr {
	case "name":
		if base.Name == nil {
			base.Name = &scim.Name{}
		}
		value, err := op.StringValue()
		if err != nil {
			return newSCIMError(http.StatusBadRequest, "invalidValue", "name."+path.SubAttr+" must be a string")
		}
		switch path.SubAttr {
		case "formatted":
			base.Name.Formatted = value
		case "givenname":
			base.Name.GivenName = value
			base.Name.Formatted = ""
		case "familyname":
			base.Name.FamilyName = value
			base.Name.Formatted = ""
		default:
			return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported path "+path.String())
		}
		base.DisplayName = ""
		return nil
	case "emails":
		if path.SubAttr != "value" || !path.HasFilter() || path.FilterAttr != "type" {
			return newSCIMError(http.StatusBadRequest, "invalidPath", "only emails[type eq \"...\"].value is supported")
		}
		value, err := op.StringValue()
		if err != nil {
			return newSCIMError(http.StatusBadRequest, "invalidValue", "email value must be a string")
		}
		for i := range base.Emails {
			if strings.EqualFold(base.Emails[i].Type, path.FilterValue) {
				base.Emails[i].Value = value
				return nil
			}
		}
		return newSCIMError(http.StatusBadRequest, "noTarget", "no email matches type "+path.FilterValue)
	case "roles":
		if path.SubAttr != "value" || !path.HasFilter() || path.FilterAttr != "primary" {
			return newSCIMError(http.StatusBadRequest, "invalidPath", "only roles[primary eq true].value is supported")
		}
		want := strings.EqualFold(path.FilterValue, "true")
		value, err := op.StringValue()
		if err != nil {
			return newSCIMError(http.StatusBadRequest, "invalidValue", "role value must be a string")
		}
		for i := range base.Roles {
			if base.Roles[i].Primary == want {
				base.Roles[i].Value = value
				return nil
			}
		}
		return newSCIMError(http.StatusBadRequest, "noTarget", "no role matches the selector")
	default:
		return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported path "+path.String())
	}
}

// applySCIMUserAttribute applies one path-less replace attribute.
func applySCIMUserAttribute(base *scim.User, name string, raw json.RawMessage) error {
	decode := func(target any) error {
		if err := json.Unmarshal(raw, target); err != nil {
			return newSCIMError(http.StatusBadRequest, "invalidValue", name+" has an invalid value")
		}
		return nil
	}
	switch name {
	case "active":
		var value bool
		if err := decode(&value); err != nil {
			return err
		}
		base.Active = &value
	case "username", "externalid", "displayname":
		var value string
		if err := decode(&value); err != nil {
			return err
		}
		setSCIMUserString(base, name, value)
	case "name":
		var value scim.Name
		if err := decode(&value); err != nil {
			return err
		}
		base.Name = &value
		base.DisplayName = ""
	case "emails":
		var value []scim.Email
		if err := decode(&value); err != nil {
			return err
		}
		base.Emails = value
	case "roles":
		var value []scim.Role
		if err := decode(&value); err != nil {
			return err
		}
		base.Roles = value
	default:
		return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported attribute "+name)
	}
	return nil
}

func setSCIMUserString(base *scim.User, name, value string) {
	switch name {
	case "username":
		base.UserName = value
	case "externalid":
		base.ExternalID = value
	case "displayname":
		base.DisplayName = value
	}
}
