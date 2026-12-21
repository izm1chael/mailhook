// Package connectors defines the provider-neutral mailbox contract used by
// MailHook. Provider implementations translate their native identifiers and
// actions into these types; the scanning pipeline never needs to know whether a
// message came from IMAP, Microsoft Graph, Gmail, or a future provider.
package connectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	ProviderIMAP         = "imap"
	ProviderMicrosoft365 = "microsoft365"
	ProviderGoogle       = "google"
)

// MessageRef is the durable provider identity for one mailbox message.
// ExternalID and FolderID are opaque provider values and must never be parsed by
// code outside the owning connector. LegacyUID is populated only for IMAP.
type MessageRef struct {
	OrganizationID     uint
	ConnectorID        uint
	MailboxID          uint
	Provider           string
	AccountName        string
	MailboxAddress     string
	FolderID           string
	InboxFolderID      string
	QuarantineFolderID string
	ExternalID         string
	LegacyUID          uint32
}

// Validate rejects incomplete identities before they enter the pipeline.
func (r MessageRef) Validate() error {
	if strings.TrimSpace(r.Provider) == "" {
		return fmt.Errorf("message provider is required")
	}
	if strings.TrimSpace(r.ExternalID) == "" {
		return fmt.Errorf("external message id is required")
	}
	if r.Provider == ProviderIMAP && strings.TrimSpace(r.AccountName) == "" {
		return fmt.Errorf("imap account name is required")
	}
	if r.Provider != ProviderIMAP && (r.ConnectorID == 0 || r.MailboxID == 0) {
		return fmt.Errorf("connector and mailbox ids are required for provider %q", r.Provider)
	}
	return nil
}

// DedupKey returns a stable, non-secret database key. IMAP retains the historic
// key format so upgrades do not duplicate existing scans.
func (r MessageRef) DedupKey() string {
	if r.Provider == ProviderIMAP {
		return fmt.Sprintf("%s:%s:%d", r.AccountName, r.FolderID, r.LegacyUID)
	}
	return fmt.Sprintf("%s:%d:%d:%s", r.Provider, r.ConnectorID, r.MailboxID, r.ExternalID)
}

// RegistryKey identifies the live action handler for this connector.
func (r MessageRef) RegistryKey() string {
	if r.Provider == ProviderIMAP {
		return r.AccountName
	}
	return fmt.Sprintf("%s:%d", r.Provider, r.ConnectorID)
}

// SafeLogID is a short irreversible identifier suitable for structured logs.
func (r MessageRef) SafeLogID() string {
	sum := sha256.Sum256([]byte(r.DedupKey()))
	return hex.EncodeToString(sum[:6])
}

// InboundMessage is the normalized unit delivered to the scanning pipeline.
type InboundMessage struct {
	Ref        MessageRef
	Raw        []byte
	ReceivedAt time.Time
	Source     string
}

// Mailbox describes a provider mailbox tracked by a connector.
type Mailbox struct {
	ID             uint
	OrganizationID uint
	ConnectorID    uint
	ExternalID     string
	Address        string
	DisplayName    string
	InboxFolderID  string
	QuarantineID   string
	SyncFrom       time.Time
}

// MessageMetadata is returned by incremental synchronization before MIME is fetched.
type MessageMetadata struct {
	ExternalID        string
	FolderID          string
	InternetMessageID string
	ReceivedAt        time.Time
	Deleted           bool
}

// SyncPage is one page of a provider's incremental change stream.
type SyncPage struct {
	Messages   []MessageMetadata
	NextCursor string
	Complete   bool
}

// Health is a provider-neutral connector health snapshot.
type Health struct {
	Status         string
	Message        string
	LastSuccess    time.Time
	LastFailure    time.Time
	ThrottledUntil time.Time
}

// Actions performs provider mutations using opaque MessageRef values.
type Actions interface {
	MoveToQuarantine(context.Context, MessageRef) (MessageRef, error)
	ReleaseToInbox(context.Context, MessageRef) (MessageRef, error)
	DeleteMessage(context.Context, MessageRef) error
	FlagMessage(context.Context, MessageRef) error
	BulkReleaseToInbox(context.Context, []MessageRef) error
	BulkDeleteMessages(context.Context, []MessageRef) error
}

// Connector is implemented by each provider integration.
type Connector interface {
	Provider() string
	Test(context.Context) error
	ListMailboxes(context.Context) ([]Mailbox, error)
	Sync(context.Context, Mailbox, string) (SyncPage, error)
	FetchMessage(context.Context, Mailbox, string) ([]byte, error)
	Actions() Actions
	Health() Health
	Close() error
}
