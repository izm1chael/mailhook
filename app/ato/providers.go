package ato

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/googleworkspace"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
)

// MailboxClient collects the ATO-relevant configuration of one mailbox. The
// production implementation wraps the real provider connectors, so tests can
// inject clients pointed at httptest servers through RunnerConfig.ClientFactory.
type MailboxClient interface {
	Provider() string
	Snapshot(ctx context.Context, mailbox connectors.Mailbox, since time.Time) (Snapshot, error)
	Close() error
}

// RequiredScopes documents the provider permissions each poll needs; it is
// surfaced in the "forbidden" health message.
func RequiredScopes(provider string) string {
	switch provider {
	case connectors.ProviderMicrosoft365:
		return "MailboxSettings.Read, Mail.Read (and SecurityEvents.Read.All for security alerts)"
	case connectors.ProviderGoogle:
		return "gmail.settings.basic via domain-wide delegation"
	default:
		return "unknown provider"
	}
}

// IsForbidden reports whether err is a provider 403, which means the
// deployment is missing a scope rather than the connector being broken.
func IsForbidden(err error) bool {
	var graphErr *microsoft365.APIError
	if errors.As(err, &graphErr) {
		return graphErr.Status == http.StatusForbidden
	}
	var googleErr *googleworkspace.APIError
	if errors.As(err, &googleErr) {
		return googleErr.Status == http.StatusForbidden
	}
	return false
}

// ProviderConfig carries the deployment's ATO provider settings.
type ProviderConfig struct {
	// SecurityAlerts reads Microsoft Graph security alerts. It needs the
	// SecurityEvents.Read.All permission; leaving it off avoids a guaranteed
	// 403 on tenants that did not grant it.
	SecurityAlerts bool
}

// NewProviderClient builds the production mailbox client for a stored
// connector and its encrypted credential row.
func NewProviderClient(conn db.Connector, cred db.OAuthCredential, cfg ProviderConfig) (MailboxClient, error) {
	switch conn.Provider {
	case connectors.ProviderMicrosoft365:
		client, err := microsoft365.New(microsoft365.Config{
			TenantID:     cred.TenantID,
			ClientID:     cred.ClientID,
			ClientSecret: string(cred.ClientSecret),
		})
		if err != nil {
			return nil, err
		}
		return &microsoftATOClient{client: client, securityAlerts: cfg.SecurityAlerts}, nil
	case connectors.ProviderGoogle:
		var meta struct {
			PrivateKeyID string `json:"private_key_id"`
		}
		if len(cred.Metadata) > 0 {
			_ = json.Unmarshal([]byte(cred.Metadata), &meta)
		}
		client, err := googleworkspace.New(googleworkspace.Config{
			ServiceAccountEmail: cred.ClientID,
			PrivateKeyPEM:       string(cred.ClientSecret),
			PrivateKeyID:        meta.PrivateKeyID,
		})
		if err != nil {
			return nil, err
		}
		return &googleATOClient{client: client}, nil
	default:
		return nil, fmt.Errorf("ato: unsupported provider %q", conn.Provider)
	}
}

type microsoftATOClient struct {
	client         *microsoft365.Client
	securityAlerts bool

	mu        sync.Mutex
	alerts    []microsoft365.SecurityAlert
	alertsAt  time.Time
	alertsErr error
}

func (a *microsoftATOClient) Provider() string { return connectors.ProviderMicrosoft365 }
func (a *microsoftATOClient) Close() error     { return a.client.Close() }

func (a *microsoftATOClient) Snapshot(ctx context.Context, mailbox connectors.Mailbox, since time.Time) (Snapshot, error) {
	snap := Snapshot{Provider: connectors.ProviderMicrosoft365, MailboxAddress: mailbox.Address}
	rules, err := a.client.ListInboxRules(ctx, mailbox.ExternalID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("list inbox rules: %w", err)
	}
	snap.MicrosoftRules = rules
	folders, err := a.client.ListMailFolders(ctx, mailbox.ExternalID)
	if err != nil {
		// Folder names only explain rule destinations; missing them degrades
		// the detail, not the detection.
		snap.Warnings = append(snap.Warnings, "mail folder lookup failed: "+err.Error())
	} else {
		snap.MicrosoftFolders = folders
	}
	if a.securityAlerts {
		alerts, err := a.alertsFor(ctx, since)
		if err != nil {
			snap.Warnings = append(snap.Warnings, "security alerts unavailable: "+err.Error())
		} else {
			snap.MicrosoftAlerts = alerts
		}
	}
	return snap, nil
}

// alertsFor caches tenant-wide alerts for a few minutes: the endpoint is not
// mailbox-scoped and every mailbox of a connector would otherwise refetch it.
func (a *microsoftATOClient) alertsFor(ctx context.Context, since time.Time) ([]microsoft365.SecurityAlert, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.alertsAt.IsZero() && time.Since(a.alertsAt) < 5*time.Minute {
		return a.alerts, a.alertsErr
	}
	alerts, err := a.client.ListSecurityAlerts(ctx, since, 50)
	a.alerts, a.alertsAt, a.alertsErr = alerts, time.Now(), err
	return alerts, err
}

type googleATOClient struct {
	client *googleworkspace.Client
}

func (a *googleATOClient) Provider() string { return connectors.ProviderGoogle }
func (a *googleATOClient) Close() error     { return a.client.Close() }

func (a *googleATOClient) Snapshot(ctx context.Context, mailbox connectors.Mailbox, _ time.Time) (Snapshot, error) {
	snap := Snapshot{Provider: connectors.ProviderGoogle, MailboxAddress: mailbox.Address}
	forwarding, err := a.client.ListForwardingAddresses(ctx, mailbox.Address)
	if err != nil {
		return Snapshot{}, fmt.Errorf("list forwarding addresses: %w", err)
	}
	snap.GoogleForwarding = forwarding
	auto, err := a.client.GetAutoForwarding(ctx, mailbox.Address)
	if err != nil {
		return Snapshot{}, fmt.Errorf("get auto forwarding: %w", err)
	}
	snap.GoogleAutoForwarding = &auto
	filters, err := a.client.ListFilters(ctx, mailbox.Address)
	if err != nil {
		return Snapshot{}, fmt.Errorf("list filters: %w", err)
	}
	snap.GoogleFilters = filters
	if sendAs, err := a.client.ListSendAs(ctx, mailbox.Address); err != nil {
		snap.Warnings = append(snap.Warnings, "send-as lookup failed: "+err.Error())
	} else {
		snap.GoogleSendAs = sendAs
	}
	if pop, err := a.client.GetPOPSettings(ctx, mailbox.Address); err != nil {
		snap.Warnings = append(snap.Warnings, "POP settings lookup failed: "+err.Error())
	} else {
		snap.GooglePOP = &pop
	}
	if imap, err := a.client.GetIMAPSettings(ctx, mailbox.Address); err != nil {
		snap.Warnings = append(snap.Warnings, "IMAP settings lookup failed: "+err.Error())
	} else {
		snap.GoogleIMAP = &imap
	}
	return snap, nil
}
