package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scim"
)

// groupFilterAttrs is the whitelist of filterable Group attributes. displayName
// compares case-insensitively like userName; externalId and id are exact.
var groupFilterAttrs = map[string]scim.AttrKind{
	"displayname": scim.AttrCaseInsensitiveString,
	"externalid":  scim.AttrString,
	"id":          scim.AttrID,
}

// groupSortColumns maps sortBy values to columns.
var groupSortColumns = map[string]string{
	"displayname": "display_name",
	"externalid":  "external_id",
	"id":          "id",
}

// listGroups handles GET /Groups.
func (h *SCIMHandler) listGroups(w http.ResponseWriter, r *http.Request) {
	orgID := h.orgID(r)
	filter, err := scim.ParseFilter(r.URL.Query().Get("filter"), groupFilterAttrs)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	page, ok := h.parsePagination(w, r)
	if !ok {
		return
	}
	column, direction, ok := h.parseSort(w, r, groupSortColumns)
	if !ok {
		return
	}

	base := h.gdb.Model(&db.SCIMGroup{}).Where("organization_id = ?", orgID)
	if filter != nil {
		for _, term := range filter.Terms {
			switch term.Attr {
			case "displayname":
				base = base.Where("LOWER(display_name) = ?", strings.ToLower(term.Value))
			case "externalid":
				base = base.Where("external_id = ?", term.Value)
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
	resources := make([]scim.Group, 0)
	if page.count > 0 {
		var groups []db.SCIMGroup
		order := "display_name ASC, id ASC"
		if column != "" {
			order = column + " " + direction + ", id ASC"
		}
		if err := base.Session(&gorm.Session{}).Order(order).
			Offset(page.startIndex - 1).Limit(page.count).Find(&groups).Error; err != nil {
			h.fail(w, err)
			return
		}
		ids := make([]uint, 0, len(groups))
		for _, group := range groups {
			ids = append(ids, group.ID)
		}
		members, err := h.membersForGroups(ids)
		if err != nil {
			h.fail(w, err)
			return
		}
		for _, group := range groups {
			resources = append(resources, scim.GroupFromDB(group, members[group.ID], h.baseURL()))
		}
	}
	h.writeJSON(w, http.StatusOK, scim.NewListResponse(int(total), page.startIndex, resources))
}

// getGroup handles GET /Groups/{id}.
func (h *SCIMHandler) getGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "group not found")
		return
	}
	var group db.SCIMGroup
	if err := h.gdb.Where("organization_id = ? AND id = ?", h.orgID(r), id).First(&group).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "group not found")
			return
		}
		h.fail(w, err)
		return
	}
	members, err := h.membersForGroups([]uint{group.ID})
	if err != nil {
		h.fail(w, err)
		return
	}
	h.writeResource(w, http.StatusOK, scim.GroupFromDB(group, members[group.ID], h.baseURL()), scim.GroupETag(group), "")
}

// createGroup handles POST /Groups.
func (h *SCIMHandler) createGroup(w http.ResponseWriter, r *http.Request) {
	orgID := h.orgID(r)
	var payload scim.Group
	if !h.decode(w, r, &payload) {
		return
	}
	payload.DisplayName = strings.TrimSpace(payload.DisplayName)
	payload.ExternalID = strings.TrimSpace(payload.ExternalID)
	if payload.DisplayName == "" {
		h.writeError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}

	var group db.SCIMGroup
	var memberIDs []uint
	err := h.gdb.Write(func(tx *gorm.DB) error {
		ids, err := h.validateGroupMembers(tx, orgID, payload.Members)
		if err != nil {
			return err
		}
		memberIDs = ids
		if err := checkSCIMGroupConflicts(tx, orgID, 0, payload.ExternalID); err != nil {
			return err
		}
		group = db.SCIMGroup{OrganizationID: orgID, ExternalID: payload.ExternalID, DisplayName: payload.DisplayName}
		if err := tx.Create(&group).Error; err != nil {
			return err
		}
		return replaceSCIMGroupMembers(tx, group.ID, ids)
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	h.recomputeGroupRoles(r, orgID, memberIDs)
	h.audit(r, ActionSCIMGroupCreated, "group", strconv.FormatUint(uint64(group.ID), 10),
		map[string]any{"members": len(memberIDs)})
	h.respondGroup(w, r, http.StatusCreated, group, true)
}

// putGroup handles PUT /Groups/{id}: displayName, externalId and members are
// fully replaced.
func (h *SCIMHandler) putGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "group not found")
		return
	}
	var payload scim.Group
	if !h.decode(w, r, &payload) {
		return
	}
	payload.DisplayName = strings.TrimSpace(payload.DisplayName)
	payload.ExternalID = strings.TrimSpace(payload.ExternalID)
	if payload.DisplayName == "" {
		h.writeError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	h.persistGroupUpdate(w, r, id, payload)
}

// patchGroup handles PATCH /Groups/{id} with add/replace/remove operations on
// displayName, externalId and members (including members[value eq "42"]).
func (h *SCIMHandler) patchGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "group not found")
		return
	}
	var existing db.SCIMGroup
	if err := h.gdb.Where("organization_id = ? AND id = ?", h.orgID(r), id).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "group not found")
			return
		}
		h.fail(w, err)
		return
	}
	if !ifMatch(r, scim.GroupETag(existing)) {
		h.writeError(w, http.StatusPreconditionFailed, "preconditionFailed", "If-Match does not match the current resource version")
		return
	}
	patch, ok := h.decodePatch(w, r)
	if !ok {
		return
	}
	members, err := h.membersForGroups([]uint{existing.ID})
	if err != nil {
		h.fail(w, err)
		return
	}
	base := scim.GroupFromDB(existing, members[existing.ID], h.baseURL())
	for _, op := range patch.Operations {
		if err := applySCIMGroupPatch(&base, op); err != nil {
			h.fail(w, err)
			return
		}
	}
	base.DisplayName = strings.TrimSpace(base.DisplayName)
	base.ExternalID = strings.TrimSpace(base.ExternalID)
	if base.DisplayName == "" {
		h.writeError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	h.persistGroupUpdate(w, r, id, base)
}

// persistGroupUpdate applies a complete Group representation. A write that
// changes no field or membership keeps the ETag and writes no audit row.
func (h *SCIMHandler) persistGroupUpdate(w http.ResponseWriter, r *http.Request, id uint, payload scim.Group) {
	orgID := h.orgID(r)
	var existing db.SCIMGroup
	if err := h.gdb.Where("organization_id = ? AND id = ?", orgID, id).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "group not found")
			return
		}
		h.fail(w, err)
		return
	}
	etag := scim.GroupETag(existing)
	if !ifMatch(r, etag) {
		h.writeError(w, http.StatusPreconditionFailed, "preconditionFailed", "If-Match does not match the current resource version")
		return
	}
	oldMemberIDs, err := h.groupMemberIDs(existing.ID)
	if err != nil {
		h.fail(w, err)
		return
	}

	changed := false
	var newMemberIDs []uint
	var updated db.SCIMGroup
	err = h.gdb.Write(func(tx *gorm.DB) error {
		ids, err := h.validateGroupMembers(tx, orgID, payload.Members)
		if err != nil {
			return err
		}
		newMemberIDs = ids
		if err := checkSCIMGroupConflicts(tx, orgID, existing.ID, payload.ExternalID); err != nil {
			return err
		}
		desired := existing
		desired.DisplayName = payload.DisplayName
		desired.ExternalID = payload.ExternalID
		changed = desired.DisplayName != existing.DisplayName ||
			desired.ExternalID != existing.ExternalID ||
			!sameIDSet(oldMemberIDs, ids)
		if !changed {
			updated = existing
			return nil
		}
		if err := tx.Save(&desired).Error; err != nil {
			return err
		}
		if err := replaceSCIMGroupMembers(tx, desired.ID, ids); err != nil {
			return err
		}
		updated = desired
		return nil
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	if !changed {
		h.respondGroup(w, r, http.StatusOK, existing, false)
		return
	}
	h.recomputeGroupRoles(r, orgID, unionIDs(oldMemberIDs, newMemberIDs))
	h.audit(r, ActionSCIMGroupUpdated, "group", strconv.FormatUint(uint64(updated.ID), 10),
		map[string]any{"members": len(newMemberIDs)})
	h.respondGroup(w, r, http.StatusOK, updated, false)
}

// deleteGroup handles DELETE /Groups/{id}. Unlike users, groups are real rows:
// deleting one only removes the group and its memberships, never a user.
func (h *SCIMHandler) deleteGroup(w http.ResponseWriter, r *http.Request) {
	orgID := h.orgID(r)
	id, ok := scimPathID(r)
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "group not found")
		return
	}
	var group db.SCIMGroup
	if err := h.gdb.Where("organization_id = ? AND id = ?", orgID, id).First(&group).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			h.writeError(w, http.StatusNotFound, "", "group not found")
			return
		}
		h.fail(w, err)
		return
	}
	memberIDs, err := h.groupMemberIDs(group.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Where("group_id = ?", group.ID).Delete(&db.SCIMGroupMember{}).Error; err != nil {
			return err
		}
		return tx.Delete(&db.SCIMGroup{}, group.ID).Error
	}); err != nil {
		h.fail(w, err)
		return
	}
	h.recomputeGroupRoles(r, orgID, memberIDs)
	h.audit(r, ActionSCIMGroupDeleted, "group", strconv.FormatUint(uint64(group.ID), 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

// respondGroup writes one group representation with its ETag.
func (h *SCIMHandler) respondGroup(w http.ResponseWriter, r *http.Request, status int, group db.SCIMGroup, created bool) {
	members, err := h.membersForGroups([]uint{group.ID})
	if err != nil {
		h.fail(w, err)
		return
	}
	location := ""
	if created {
		location = strings.TrimRight(h.baseURL(), "/") + "/Groups/" + strconv.FormatUint(uint64(group.ID), 10)
	}
	h.writeResource(w, status, scim.GroupFromDB(group, members[group.ID], h.baseURL()), scim.GroupETag(group), location)
}

// membersForGroups resolves memberships for the given groups in two queries
// (membership rows, then usernames) instead of one per group.
func (h *SCIMHandler) membersForGroups(groupIDs []uint) (map[uint][]scim.Member, error) {
	out := make(map[uint][]scim.Member, len(groupIDs))
	if len(groupIDs) == 0 {
		return out, nil
	}
	var rows []db.SCIMGroupMember
	if err := h.gdb.Where("group_id IN ?", groupIDs).Order("group_id, user_id").Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return out, nil
	}
	userIDs := make([]uint, 0, len(rows))
	for _, row := range rows {
		userIDs = append(userIDs, row.UserID)
	}
	var users []db.User
	if err := h.gdb.Where("id IN ?", userIDs).Find(&users).Error; err != nil {
		return nil, err
	}
	names := make(map[uint]string, len(users))
	for _, user := range users {
		names[user.ID] = user.Username
	}
	for _, row := range rows {
		value := strconv.FormatUint(uint64(row.UserID), 10)
		out[row.GroupID] = append(out[row.GroupID], scim.Member{
			Value:   value,
			Display: names[row.UserID],
			Type:    "User",
			Ref:     strings.TrimRight(h.baseURL(), "/") + "/Users/" + value,
		})
	}
	return out, nil
}

// groupMemberIDs returns the user ids in one group.
func (h *SCIMHandler) groupMemberIDs(groupID uint) ([]uint, error) {
	var ids []uint
	err := h.gdb.Model(&db.SCIMGroupMember{}).Where("group_id = ?", groupID).Order("user_id").Pluck("user_id", &ids).Error
	return ids, err
}

// validateGroupMembers turns member values into organization-scoped user ids.
// A member that is not a user of this organization is an invalidValue error,
// never a cross-organization reference.
func (h *SCIMHandler) validateGroupMembers(tx *gorm.DB, orgID uint, members []scim.Member) ([]uint, error) {
	ids := make([]uint, 0, len(members))
	seen := make(map[uint]bool, len(members))
	for _, member := range members {
		n, err := strconv.ParseUint(strings.TrimSpace(member.Value), 10, 64)
		if err != nil || n == 0 {
			return nil, newSCIMError(http.StatusBadRequest, "invalidValue", "member value must be a user id")
		}
		id := uint(n)
		if seen[id] {
			continue
		}
		var count int64
		if err := tx.Model(&db.User{}).Where("id = ? AND organization_id = ?", id, orgID).Count(&count).Error; err != nil {
			return nil, err
		}
		if count == 0 {
			return nil, newSCIMError(http.StatusBadRequest, "invalidValue",
				fmt.Sprintf("member %d is not a user in this organization", id))
		}
		seen[id] = true
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// replaceSCIMGroupMembers rewrites one group's membership rows.
func replaceSCIMGroupMembers(tx *gorm.DB, groupID uint, userIDs []uint) error {
	if err := tx.Where("group_id = ?", groupID).Delete(&db.SCIMGroupMember{}).Error; err != nil {
		return err
	}
	for _, userID := range userIDs {
		if err := tx.Create(&db.SCIMGroupMember{GroupID: groupID, UserID: userID}).Error; err != nil {
			return err
		}
	}
	return nil
}

// checkSCIMGroupConflicts rejects a duplicate externalId within an organization.
func checkSCIMGroupConflicts(tx *gorm.DB, orgID, excludeID uint, externalID string) error {
	externalID = strings.TrimSpace(externalID)
	if externalID == "" {
		return nil
	}
	var count int64
	if err := tx.Model(&db.SCIMGroup{}).
		Where("organization_id = ? AND id <> ? AND external_id = ?", orgID, excludeID, externalID).
		Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return newSCIMError(http.StatusConflict, "uniqueness", "externalId is already in use")
	}
	return nil
}

// recomputeGroupRoles re-derives the role of every user touched by a group
// change: the highest role mapped from their remaining groups wins, the
// configured default applies only when no group maps, otherwise the role is
// left unchanged. The last enabled administrator is never demoted: that user
// is skipped and audited as SCIM_ROLE_SKIP_LAST_ADMIN. Session revocation and
// audit rows happen strictly after the transaction commits.
func (h *SCIMHandler) recomputeGroupRoles(r *http.Request, orgID uint, userIDs []uint) {
	if h.gdb == nil || h.cfg == nil || len(userIDs) == 0 {
		return
	}
	type outcome struct {
		userID  uint
		oldRole string
		newRole string
		skipped bool
	}
	var outcomes []outcome
	err := h.gdb.Write(func(tx *gorm.DB) error {
		for _, userID := range uniqueIDs(userIDs) {
			var user db.User
			if err := tx.Where("id = ? AND organization_id = ?", userID, orgID).First(&user).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					continue
				}
				return err
			}
			mapped, err := h.mappedGroupRole(tx, user.ID, orgID)
			if err != nil {
				return err
			}
			if mapped == "" {
				if h.cfg.SCIMDefaultRole == "" {
					continue // no mapping and no default: leave the role alone
				}
				mapped = h.cfg.SCIMDefaultRole
			}
			if mapped == user.Role {
				continue
			}
			oldRole := user.Role
			user.Role = mapped
			if err := h.gdb.SaveUserGuardedTx(tx, &user); err != nil {
				if errors.Is(err, db.ErrLastAdministrator) {
					outcomes = append(outcomes, outcome{userID: userID, oldRole: oldRole, newRole: mapped, skipped: true})
					continue
				}
				return err
			}
			outcomes = append(outcomes, outcome{userID: userID, oldRole: oldRole, newRole: mapped})
		}
		return nil
	})
	if err != nil {
		if h.log != nil {
			h.log.Error("SCIM group role recompute failed", "err", err)
		}
		return
	}
	for _, o := range outcomes {
		id := strconv.FormatUint(uint64(o.userID), 10)
		if o.skipped {
			h.audit(r, ActionSCIMRoleSkipAdmin, "user", id,
				map[string]any{"current_role": o.oldRole, "attempted_role": o.newRole, "source": "group"})
			continue
		}
		h.audit(r, ActionSCIMUserRoleChanged, "user", id,
			map[string]any{"role": o.newRole, "previous_role": o.oldRole, "source": "group"})
		if h.sessions != nil {
			h.sessions.DeleteUser(o.userID)
		}
	}
}

// applySCIMGroupPatch applies one add/replace/remove operation to base.
func applySCIMGroupPatch(base *scim.Group, op scim.PatchOperation) error {
	opName := strings.ToLower(strings.TrimSpace(op.Op))
	switch opName {
	case scim.PatchAdd, scim.PatchReplace, scim.PatchRemove:
	default:
		return newSCIMError(http.StatusBadRequest, "invalidSyntax", "op must be add, replace or remove")
	}
	path, err := scim.ParsePath(op.Path)
	if err != nil {
		return newSCIMError(http.StatusBadRequest, "invalidPath", err.Error())
	}
	if path.Attr == "" {
		if opName == scim.PatchRemove {
			return newSCIMError(http.StatusBadRequest, "invalidPath", "a path is required for remove")
		}
		attributes, err := op.ObjectValue()
		if err != nil {
			return newSCIMError(http.StatusBadRequest, "invalidSyntax", err.Error())
		}
		for name, raw := range attributes {
			switch strings.ToLower(name) {
			case "displayname":
				var value string
				if err := jsonUnmarshal(raw, &value); err != nil {
					return newSCIMError(http.StatusBadRequest, "invalidValue", "displayName must be a string")
				}
				base.DisplayName = value
			case "externalid":
				var value string
				if err := jsonUnmarshal(raw, &value); err != nil {
					return newSCIMError(http.StatusBadRequest, "invalidValue", "externalId must be a string")
				}
				base.ExternalID = value
			case "members":
				var members []scim.Member
				if err := jsonUnmarshal(raw, &members); err != nil {
					return newSCIMError(http.StatusBadRequest, "invalidValue", "members must be an array")
				}
				base.Members = members
			default:
				return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported attribute "+name)
			}
		}
		return nil
	}

	switch path.Attr {
	case "displayname", "externalid":
		if path.SubAttr != "" || path.HasFilter() {
			return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported path "+path.String())
		}
		value := ""
		if opName != scim.PatchRemove {
			value, err = op.StringValue()
			if err != nil {
				return newSCIMError(http.StatusBadRequest, "invalidValue", path.Attr+" must be a string")
			}
		}
		if path.Attr == "displayname" {
			base.DisplayName = value
		} else {
			base.ExternalID = value
		}
		return nil
	case "members":
		if path.SubAttr != "" {
			return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported path "+path.String())
		}
		return applySCIMMembersPatch(&base.Members, opName, path, op)
	default:
		return newSCIMError(http.StatusBadRequest, "invalidPath", "unsupported path "+path.String())
	}
}

// applySCIMMembersPatch implements members, members[value eq "42"] and the
// path-less member operations.
func applySCIMMembersPatch(members *[]scim.Member, opName string, path scim.PatchPath, op scim.PatchOperation) error {
	if path.HasFilter() {
		if path.FilterAttr != "value" {
			return newSCIMError(http.StatusBadRequest, "invalidPath", "only members[value eq \"...\"] is supported")
		}
		index := -1
		for i, member := range *members {
			if member.Value == path.FilterValue {
				index = i
				break
			}
		}
		switch opName {
		case scim.PatchRemove:
			if index < 0 {
				return newSCIMError(http.StatusBadRequest, "noTarget", "no member matches value "+path.FilterValue)
			}
			*members = append((*members)[:index], (*members)[index+1:]...)
			return nil
		case scim.PatchReplace, scim.PatchAdd:
			values, err := decodeSCIMMembers(op)
			if err != nil {
				return err
			}
			if len(values) != 1 {
				return newSCIMError(http.StatusBadRequest, "invalidValue", "filtered member operation takes exactly one member")
			}
			if index < 0 {
				if opName == scim.PatchReplace {
					return newSCIMError(http.StatusBadRequest, "noTarget", "no member matches value "+path.FilterValue)
				}
				*members = append(*members, values[0])
				return nil
			}
			(*members)[index] = values[0]
			return nil
		}
	}

	switch opName {
	case scim.PatchReplace:
		values, err := decodeSCIMMembers(op)
		if err != nil {
			return err
		}
		*members = values
		return nil
	case scim.PatchAdd:
		values, err := decodeSCIMMembers(op)
		if err != nil {
			return err
		}
		for _, value := range values {
			exists := false
			for _, member := range *members {
				if member.Value == value.Value {
					exists = true
					break
				}
			}
			if !exists {
				*members = append(*members, value)
			}
		}
		return nil
	case scim.PatchRemove:
		if len(op.Value) == 0 {
			*members = nil
			return nil
		}
		values, err := decodeSCIMMembers(op)
		if err != nil {
			return err
		}
		remove := make(map[string]bool, len(values))
		for _, value := range values {
			remove[value.Value] = true
		}
		kept := (*members)[:0]
		for _, member := range *members {
			if !remove[member.Value] {
				kept = append(kept, member)
			}
		}
		*members = kept
		return nil
	}
	return nil
}

// decodeSCIMMembers accepts both the array form and a single member object.
func decodeSCIMMembers(op scim.PatchOperation) ([]scim.Member, error) {
	var members []scim.Member
	if err := op.DecodeValue(&members); err == nil {
		return members, nil
	}
	var member scim.Member
	if err := op.DecodeValue(&member); err != nil {
		return nil, newSCIMError(http.StatusBadRequest, "invalidValue", "members must be an array of member objects")
	}
	return []scim.Member{member}, nil
}

// jsonUnmarshal is a tiny indirection so the patch code can decode raw values.
func jsonUnmarshal(raw []byte, target any) error {
	return json.Unmarshal(raw, target)
}

func sameIDSet(a, b []uint) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[uint]int, len(a))
	for _, id := range a {
		set[id]++
	}
	for _, id := range b {
		if set[id] == 0 {
			return false
		}
		set[id]--
	}
	return true
}

func unionIDs(a, b []uint) []uint {
	out := make([]uint, 0, len(a)+len(b))
	seen := make(map[uint]bool, len(a)+len(b))
	for _, id := range append(append([]uint{}, a...), b...) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func uniqueIDs(ids []uint) []uint {
	out := make([]uint, 0, len(ids))
	seen := make(map[uint]bool, len(ids))
	for _, id := range ids {
		if id != 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
