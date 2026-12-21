package mock

import (
	"context"
	"fmt"
	"sync"

	"github.com/izm1chael/mailhook/connectors"
)

// Connector is a deterministic in-memory provider used by integration tests.
type Connector struct {
	mu        sync.Mutex
	Mailboxes []connectors.Mailbox
	Pages     map[string]connectors.SyncPage
	Messages  map[string][]byte
	Moves     []connectors.MessageRef
	Deletes   []connectors.MessageRef
	Flags     []connectors.MessageRef
}

func New() *Connector {
	return &Connector{Pages: map[string]connectors.SyncPage{}, Messages: map[string][]byte{}}
}
func (c *Connector) Provider() string           { return "mock" }
func (c *Connector) Test(context.Context) error { return nil }
func (c *Connector) ListMailboxes(context.Context) ([]connectors.Mailbox, error) {
	return append([]connectors.Mailbox(nil), c.Mailboxes...), nil
}
func (c *Connector) Sync(_ context.Context, _ connectors.Mailbox, cursor string) (connectors.SyncPage, error) {
	p, ok := c.Pages[cursor]
	if !ok {
		return connectors.SyncPage{}, fmt.Errorf("unknown cursor %q", cursor)
	}
	return p, nil
}
func (c *Connector) FetchMessage(_ context.Context, _ connectors.Mailbox, id string) ([]byte, error) {
	raw, ok := c.Messages[id]
	if !ok {
		return nil, fmt.Errorf("message %q not found", id)
	}
	return append([]byte(nil), raw...), nil
}
func (c *Connector) Actions() connectors.Actions { return c }
func (c *Connector) Health() connectors.Health   { return connectors.Health{Status: "healthy"} }
func (c *Connector) Close() error                { return nil }
func (c *Connector) MoveToQuarantine(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ref.FolderID = "quarantine"
	c.Moves = append(c.Moves, ref)
	return ref, nil
}
func (c *Connector) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ref.FolderID = "inbox"
	c.Moves = append(c.Moves, ref)
	return ref, nil
}
func (c *Connector) DeleteMessage(_ context.Context, ref connectors.MessageRef) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Deletes = append(c.Deletes, ref)
	return nil
}
func (c *Connector) FlagMessage(_ context.Context, ref connectors.MessageRef) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Flags = append(c.Flags, ref)
	return nil
}
func (c *Connector) BulkReleaseToInbox(ctx context.Context, refs []connectors.MessageRef) error {
	for _, ref := range refs {
		if _, err := c.ReleaseToInbox(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}
func (c *Connector) BulkDeleteMessages(ctx context.Context, refs []connectors.MessageRef) error {
	for _, ref := range refs {
		if err := c.DeleteMessage(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}
