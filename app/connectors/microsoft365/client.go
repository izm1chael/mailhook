// Package microsoft365 implements Microsoft Graph mailbox primitives for MailHook.
// It intentionally uses only the Go standard library so the security-sensitive
// OAuth and webhook surface stays small and auditable.
package microsoft365

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/connectors"
)

const (
	defaultGraphBaseURL         = "https://graph.microsoft.com/v1.0"
	maxGraphJSONResponseBytes   = int64(8 << 20)
	maxGraphMIMEResponseBytes   = int64(160 << 20)
	immutableIDPreferenceHeader = `IdType="ImmutableId"`
)

type Config struct {
	TenantID             string
	ClientID             string
	ClientSecret         string
	GraphBaseURL         string
	TokenURL             string
	NotificationURL      string
	LifecycleURL         string
	QuarantineFolderName string
	ClientState          string
	HTTPClient           *http.Client
}

func (c Config) validate() error {
	for name, value := range map[string]string{"tenant_id": c.TenantID, "client_id": c.ClientID, "client_secret": c.ClientSecret} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("microsoft365 %s is required", name)
		}
	}
	if c.GraphBaseURL == "" {
		c.GraphBaseURL = defaultGraphBaseURL
	}
	u, err := url.Parse(c.GraphBaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid graph base url")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return fmt.Errorf("graph base url must use https")
	}
	return nil
}

type tokenState struct {
	AccessToken string
	ExpiresAt   time.Time
}

type Client struct {
	cfg      Config
	http     *http.Client
	mu       sync.Mutex
	token    tokenState
	healthMu sync.RWMutex
	health   connectors.Health
}

func New(cfg Config) (*Client, error) {
	if cfg.GraphBaseURL == "" {
		cfg.GraphBaseURL = defaultGraphBaseURL
	}
	if cfg.QuarantineFolderName == "" {
		cfg.QuarantineFolderName = "MailHook Quarantine"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, http: cfg.HTTPClient, health: connectors.Health{Status: "starting"}}, nil
}

func (c *Client) Provider() string            { return connectors.ProviderMicrosoft365 }
func (c *Client) Actions() connectors.Actions { return c }
func (c *Client) Close() error                { return nil }
func (c *Client) Health() connectors.Health {
	c.healthMu.RLock()
	defer c.healthMu.RUnlock()
	return c.health
}

func (c *Client) setSuccess() {
	c.healthMu.Lock()
	c.health.Status = "healthy"
	c.health.Message = ""
	c.health.LastSuccess = time.Now()
	c.health.ThrottledUntil = time.Time{}
	c.healthMu.Unlock()
}
func (c *Client) setFailure(err error) {
	c.healthMu.Lock()
	c.health.Status = "degraded"
	c.health.Message = err.Error()
	c.health.LastFailure = time.Now()
	c.healthMu.Unlock()
}

func (c *Client) tokenEndpoint() string {
	if c.cfg.TokenURL != "" {
		return c.cfg.TokenURL
	}
	return "https://login.microsoftonline.com/" + url.PathEscape(c.cfg.TenantID) + "/oauth2/v2.0/token"
}

func (c *Client) accessToken(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.token.AccessToken != "" && time.Until(c.token.ExpiresAt) > 2*time.Minute {
		return c.token.AccessToken, nil
	}

	form := url.Values{}
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "https://graph.microsoft.com/.default")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenEndpoint(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		c.setFailure(err)
		return "", fmt.Errorf("microsoft token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", graphError(resp.StatusCode, body)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("token response did not contain access_token")
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	c.token = tokenState{AccessToken: out.AccessToken, ExpiresAt: time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)}
	c.setSuccess()
	return out.AccessToken, nil
}

func (c *Client) graphURL(path string) string {
	return strings.TrimRight(c.cfg.GraphBaseURL, "/") + "/" + strings.TrimLeft(path, "/")
}

func (c *Client) validateCursor(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid graph cursor: %w", err)
	}
	base, _ := url.Parse(c.cfg.GraphBaseURL)
	if u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("graph cursor contains unsupported authority or fragment")
	}
	if u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) {
		return "", fmt.Errorf("graph cursor host mismatch")
	}
	if !strings.HasPrefix(u.Path, strings.TrimRight(base.Path, "/")+"/") && u.Path != strings.TrimRight(base.Path, "/") {
		return "", fmt.Errorf("graph cursor path is outside configured API base")
	}
	return u.String(), nil
}

func (c *Client) do(ctx context.Context, method, endpoint string, payload any, accept string) (*http.Response, []byte, error) {
	var bodyBytes []byte
	var err error
	if payload != nil {
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
	}
	forceTokenRefresh := false
	for attempt := 0; attempt < 3; attempt++ {
		token, err := c.accessToken(ctx, forceTokenRefresh)
		forceTokenRefresh = false
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		// Outlook message IDs normally change when an item moves between folders.
		// Request immutable IDs consistently for delta, MIME, subscriptions, and
		// message actions so stored provider identities remain stable.
		req.Header.Set("Prefer", immutableIDPreferenceHeader)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			c.setFailure(err)
			return nil, nil, err
		}
		data, readErr := readResponseBody(resp.Body, responseBodyLimit(accept))
		resp.Body.Close()
		if readErr != nil {
			c.setFailure(readErr)
			return resp, nil, readErr
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt < 2 {
			forceTokenRefresh = true
			continue
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < 2 {
			delay := retryDelay(resp.Header.Get("Retry-After"), attempt)
			c.healthMu.Lock()
			c.health.Status = "throttled"
			c.health.ThrottledUntil = time.Now().Add(delay)
			c.healthMu.Unlock()
			select {
			case <-ctx.Done():
				return resp, data, ctx.Err()
			case <-time.After(delay):
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			err := graphError(resp.StatusCode, data)
			c.setFailure(err)
			return resp, data, err
		}
		c.setSuccess()
		return resp, data, nil
	}
	return nil, nil, errors.New("microsoft graph request retries exhausted")
}

func retryDelay(value string, attempt int) time.Duration {
	const maxRetryDelay = 5 * time.Minute
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds > 0 {
		delay := time.Duration(seconds) * time.Second
		if delay > maxRetryDelay {
			return maxRetryDelay
		}
		return delay
	}
	if when, err := http.ParseTime(strings.TrimSpace(value)); err == nil {
		delay := time.Until(when)
		if delay <= 0 {
			return time.Second
		}
		if delay > maxRetryDelay {
			return maxRetryDelay
		}
		return delay
	}
	delay := time.Duration(1<<attempt) * time.Second
	if delay > maxRetryDelay {
		return maxRetryDelay
	}
	return delay
}

func responseBodyLimit(accept string) int64 {
	if strings.EqualFold(strings.TrimSpace(accept), "message/rfc822") {
		return maxGraphMIMEResponseBytes
	}
	return maxGraphJSONResponseBytes
}

func readResponseBody(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("invalid graph response limit")
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("microsoft graph response exceeded %d bytes", limit)
	}
	return data, nil
}

func graphError(status int, body []byte) error {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &envelope)
	if envelope.Error.Code != "" || envelope.Error.Message != "" {
		return fmt.Errorf("microsoft graph %d %s: %s", status, envelope.Error.Code, envelope.Error.Message)
	}
	text := strings.TrimSpace(string(body))
	if len(text) > 300 {
		text = text[:300]
	}
	return fmt.Errorf("microsoft graph HTTP %d: %s", status, text)
}

// Test verifies OAuth client credentials without requiring broad directory permissions.
func (c *Client) Test(ctx context.Context) error { _, err := c.accessToken(ctx, true); return err }

func (c *Client) ListMailboxes(context.Context) ([]connectors.Mailbox, error) {
	return nil, errors.New("mailbox discovery requires an explicit tenant provisioning policy; seed managed mailboxes instead")
}

func (c *Client) Sync(ctx context.Context, mailbox connectors.Mailbox, cursor string) (connectors.SyncPage, error) {
	endpoint := cursor
	if endpoint == "" {
		folder := mailbox.InboxFolderID
		if folder == "" {
			folder = "inbox"
		}
		query := "$select=id,internetMessageId,receivedDateTime,parentFolderId&changeType=created"
		if !mailbox.SyncFrom.IsZero() {
			query += "&$filter=" + url.QueryEscape("receivedDateTime ge "+mailbox.SyncFrom.UTC().Format(time.RFC3339))
		}
		endpoint = c.graphURL("users/" + url.PathEscape(mailbox.ExternalID) + "/mailFolders/" + url.PathEscape(folder) + "/messages/delta?" + query)
	} else {
		var err error
		endpoint, err = c.validateCursor(endpoint)
		if err != nil {
			return connectors.SyncPage{}, err
		}
	}
	_, body, err := c.do(ctx, http.MethodGet, endpoint, nil, "application/json")
	if err != nil {
		return connectors.SyncPage{}, err
	}
	var result struct {
		Value []struct {
			ID                string    `json:"id"`
			InternetMessageID string    `json:"internetMessageId"`
			ReceivedDateTime  time.Time `json:"receivedDateTime"`
			ParentFolderID    string    `json:"parentFolderId"`
			Removed           *struct {
				Reason string `json:"reason"`
			} `json:"@removed"`
		} `json:"value"`
		NextLink  string `json:"@odata.nextLink"`
		DeltaLink string `json:"@odata.deltaLink"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return connectors.SyncPage{}, fmt.Errorf("decode graph delta: %w", err)
	}
	page := connectors.SyncPage{NextCursor: result.NextLink}
	if result.DeltaLink != "" {
		page.NextCursor = result.DeltaLink
		page.Complete = true
	}
	for _, item := range result.Value {
		if item.ID == "" {
			continue
		}
		page.Messages = append(page.Messages, connectors.MessageMetadata{ExternalID: item.ID, FolderID: item.ParentFolderID, InternetMessageID: item.InternetMessageID, ReceivedAt: item.ReceivedDateTime, Deleted: item.Removed != nil})
	}
	return page, nil
}

func (c *Client) FetchMessage(ctx context.Context, mailbox connectors.Mailbox, id string) ([]byte, error) {
	endpoint := c.graphURL("users/" + url.PathEscape(mailbox.ExternalID) + "/messages/" + url.PathEscape(id) + "/$value")
	_, body, err := c.do(ctx, http.MethodGet, endpoint, nil, "message/rfc822")
	return body, err
}

func (c *Client) MoveToQuarantine(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	if ref.MailboxAddress == "" {
		return ref, errors.New("mailbox address/external id is required")
	}
	dest := ref.QuarantineFolderID
	if dest == "" || strings.EqualFold(dest, "inbox") {
		return ref, errors.New("quarantine folder id is required on message ref")
	}
	endpoint := c.graphURL("users/" + url.PathEscape(ref.MailboxAddress) + "/messages/" + url.PathEscape(ref.ExternalID) + "/move")
	_, body, err := c.do(ctx, http.MethodPost, endpoint, map[string]string{"destinationId": dest}, "application/json")
	if err != nil {
		return ref, err
	}
	var moved struct {
		ID             string `json:"id"`
		ParentFolderID string `json:"parentFolderId"`
	}
	if err := json.Unmarshal(body, &moved); err != nil {
		return ref, fmt.Errorf("decode graph move response: %w", err)
	}
	if moved.ID != "" {
		ref.ExternalID = moved.ID
	}
	if moved.ParentFolderID != "" {
		ref.FolderID = moved.ParentFolderID
	}
	return ref, nil
}

func (c *Client) ReleaseToInbox(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	if ref.MailboxAddress == "" {
		return ref, errors.New("mailbox address/external id is required")
	}
	endpoint := c.graphURL("users/" + url.PathEscape(ref.MailboxAddress) + "/messages/" + url.PathEscape(ref.ExternalID) + "/move")
	_, body, err := c.do(ctx, http.MethodPost, endpoint, map[string]string{"destinationId": firstNonEmpty(ref.InboxFolderID, "inbox")}, "application/json")
	if err != nil {
		return ref, err
	}
	var moved struct {
		ID             string `json:"id"`
		ParentFolderID string `json:"parentFolderId"`
	}
	if err := json.Unmarshal(body, &moved); err != nil {
		return ref, err
	}
	if moved.ID != "" {
		ref.ExternalID = moved.ID
	}
	if moved.ParentFolderID != "" {
		ref.FolderID = moved.ParentFolderID
	}
	return ref, nil
}

func (c *Client) DeleteMessage(ctx context.Context, ref connectors.MessageRef) error {
	if ref.MailboxAddress == "" || ref.ExternalID == "" {
		return errors.New("mailbox address and message id are required")
	}
	endpoint := c.graphURL("users/" + url.PathEscape(ref.MailboxAddress) + "/messages/" + url.PathEscape(ref.ExternalID))
	_, _, err := c.do(ctx, http.MethodDelete, endpoint, nil, "")
	return err
}

func (c *Client) FlagMessage(ctx context.Context, ref connectors.MessageRef) error {
	if ref.MailboxAddress == "" || ref.ExternalID == "" {
		return errors.New("mailbox address and message id are required")
	}
	endpoint := c.graphURL("users/" + url.PathEscape(ref.MailboxAddress) + "/messages/" + url.PathEscape(ref.ExternalID))
	_, _, err := c.do(ctx, http.MethodPatch, endpoint, map[string]any{"flag": map[string]string{"flagStatus": "flagged"}}, "application/json")
	return err
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (c *Client) BulkReleaseToInbox(ctx context.Context, refs []connectors.MessageRef) error {
	for _, ref := range refs {
		if _, err := c.ReleaseToInbox(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}
func (c *Client) BulkDeleteMessages(ctx context.Context, refs []connectors.MessageRef) error {
	for _, ref := range refs {
		if err := c.DeleteMessage(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}

// EnsureMailFolder returns an existing top-level mail folder ID or creates it.
func (c *Client) EnsureMailFolder(ctx context.Context, mailboxExternalID, displayName string) (string, error) {
	if mailboxExternalID == "" || strings.TrimSpace(displayName) == "" {
		return "", errors.New("mailbox and folder display name are required")
	}
	filter := "displayName eq '" + strings.ReplaceAll(displayName, "'", "''") + "'"
	endpoint := c.graphURL("users/" + url.PathEscape(mailboxExternalID) + "/mailFolders?$select=id,displayName&$filter=" + url.QueryEscape(filter))
	_, body, err := c.do(ctx, http.MethodGet, endpoint, nil, "application/json")
	if err != nil {
		return "", err
	}
	var list struct {
		Value []struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return "", fmt.Errorf("decode mail folder list: %w", err)
	}
	for _, folder := range list.Value {
		if strings.EqualFold(folder.DisplayName, displayName) && folder.ID != "" {
			return folder.ID, nil
		}
	}
	endpoint = c.graphURL("users/" + url.PathEscape(mailboxExternalID) + "/mailFolders")
	_, body, err = c.do(ctx, http.MethodPost, endpoint, map[string]string{"displayName": displayName}, "application/json")
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		return "", fmt.Errorf("decode created mail folder: %w", err)
	}
	if created.ID == "" {
		return "", errors.New("created mail folder response did not contain id")
	}
	return created.ID, nil
}
