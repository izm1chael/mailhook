// Package scim implements the subset of SCIM 2.0 (RFC 7643/7644) that
// MailHook exposes for user and group provisioning: resource types, filter and
// PATCH parsing, and conversions between SCIM resources and the local
// database models.
//
// The package is deliberately transport-free. Handlers own authentication,
// organization scoping and persistence; this package only decides what a
// request means.
package scim

import (
	"encoding/json"
	"fmt"
)

// SCIM schema URNs.
const (
	SchemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaEnterprise   = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	SchemaListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaError        = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaPatchOp      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaSearchReq    = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
)

// ContentType is the media type of every SCIM response (RFC 7644 §3.1).
const ContentType = "application/scim+json"

// Meta is the resource metadata common to every SCIM resource.
type Meta struct {
	ResourceType string `json:"resourceType,omitempty"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
	Version      string `json:"version,omitempty"`
}

// Name is a user's structured name. MailHook stores only a display name, so
// Formatted is what round-trips; GivenName and FamilyName are accepted from
// IdPs and folded into the display name.
type Name struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// Email is one entry of a user's emails multi-valued attribute.
type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// Role is one entry of a user's roles multi-valued attribute. Value carries the
// MailHook role name for provisioning.
type Role struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// User is a SCIM User resource.
type User struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	Name        *Name    `json:"name,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Emails      []Email  `json:"emails,omitempty"`
	Active      *bool    `json:"active,omitempty"`
	Roles       []Role   `json:"roles,omitempty"`
	Meta        *Meta    `json:"meta,omitempty"`
}

// Member is one entry of a group's members attribute. Value is the local user
// id; Display is the user's userName.
type Member struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

// Group is a SCIM Group resource.
type Group struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId,omitempty"`
	DisplayName string   `json:"displayName"`
	Members     []Member `json:"members,omitempty"`
	Meta        *Meta    `json:"meta,omitempty"`
}

// ListResponse is the envelope of every SCIM query (RFC 7644 §3.4.2). Resources
// is always a JSON array, never null.
type ListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex,omitempty"`
	ItemsPerPage int      `json:"itemsPerPage,omitempty"`
	Resources    any      `json:"Resources"`
}

// Error is the SCIM error document. Status is a string per RFC 7644 §3.12.
type Error struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// PatchOp is the SCIM PATCH request document.
type PatchOp struct {
	Schemas    []string         `json:"schemas"`
	Operations []PatchOperation `json:"Operations"`
}

// PatchOperation is one PATCH operation. Value is kept raw because its shape
// depends on the targeted attribute.
type PatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// PATCH operation names.
const (
	PatchAdd     = "add"
	PatchReplace = "replace"
	PatchRemove  = "remove"
)

// NewListResponse builds a list envelope. resources must be a non-nil slice so
// it marshals as [] even when empty.
func NewListResponse(total, startIndex int, resources any) ListResponse {
	return ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   startIndex,
		ItemsPerPage: itemsPerPage(resources),
		Resources:    resources,
	}
}

func itemsPerPage(resources any) int {
	switch v := resources.(type) {
	case []User:
		return len(v)
	case []Group:
		return len(v)
	case []any:
		return len(v)
	default:
		return 0
	}
}

// validScimTypes is the whitelist of scimType values MailHook emits. Anything
// else is dropped rather than reflected into a response.
var validScimTypes = map[string]bool{
	"invalidFilter":      true,
	"tooMany":            true,
	"uniqueness":         true,
	"mutability":         true,
	"invalidSyntax":      true,
	"invalidPath":        true,
	"noTarget":           true,
	"invalidValue":       true,
	"invalidVers":        true,
	"sensitive":          true,
	"preconditionFailed": true,
}

// NewError builds an error document. An unknown scimType is dropped so callers
// cannot smuggle arbitrary text into the protocol field; detail carries the
// human-readable explanation.
func NewError(status int, scimType, detail string) Error {
	if !validScimTypes[scimType] {
		scimType = ""
	}
	return Error{
		Schemas:  []string{SchemaError},
		Status:   fmt.Sprintf("%d", status),
		ScimType: scimType,
		Detail:   detail,
	}
}
