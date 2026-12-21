package scim

import (
	"embed"
	"encoding/json"
	"strings"
)

//go:embed schema/*.json
var schemaFS embed.FS

func readSchema(name string) []byte {
	payload, err := schemaFS.ReadFile("schema/" + name)
	if err != nil {
		// The files are embedded at build time; a missing one is a programming
		// error, not a runtime condition.
		panic("scim: embedded schema " + name + " missing: " + err.Error())
	}
	return payload
}

// ServiceProviderConfig returns the discovery document for this provider.
func ServiceProviderConfig() []byte { return readSchema("service_provider_config.json") }

// ResourceTypes returns the ResourceTypes list response.
func ResourceTypes() []byte { return readSchema("resource_types.json") }

// ResourceTypeByID returns one ResourceType resource, if it exists.
func ResourceTypeByID(id string) ([]byte, bool) {
	return findEmbeddedResource("resource_types.json", id)
}

// Schemas returns the Schemas list response.
func Schemas() []byte { return readSchema("schemas.json") }

// SchemaByID returns one schema resource by its URN, if it exists.
func SchemaByID(id string) ([]byte, bool) { return findEmbeddedResource("schemas.json", id) }

func findEmbeddedResource(name, id string) ([]byte, bool) {
	var doc struct {
		Resources []json.RawMessage `json:"Resources"`
	}
	if err := json.Unmarshal(readSchema(name), &doc); err != nil {
		return nil, false
	}
	for _, raw := range doc.Resources {
		var header struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			continue
		}
		if strings.EqualFold(header.ID, id) {
			return raw, true
		}
	}
	return nil, false
}
