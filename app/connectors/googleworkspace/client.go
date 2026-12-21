// Package googleworkspace implements Gmail API access using a Google Workspace
// service account with domain-wide delegation. It deliberately uses the Go
// standard library so private-key handling and OAuth assertions remain auditable.
package googleworkspace

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	defaultGmailBaseURL   = "https://gmail.googleapis.com/gmail/v1"
	defaultGoogleTokenURL = "https://oauth2.googleapis.com/token" // #nosec G101 -- public OAuth endpoint URL, not a credential
	gmailModifyScope      = "https://www.googleapis.com/auth/gmail.modify"
	// gmailSettingsBasicScope reads forwarding, filters, send-as and POP/IMAP
	// settings. Domain-wide delegation must authorize it for the service
	// account client id in addition to gmail.modify.
	gmailSettingsBasicScope = "https://www.googleapis.com/auth/gmail.settings.basic"
	maxGoogleJSONResponse   = int64(8 << 20)
	maxGoogleMIMEResponse   = int64(160 << 20)
	// Raw MIME is returned base64-encoded inside a JSON envelope, which expands
	// it by 4/3. Size the JSON cap from the decoded limit plus envelope headroom
	// so the decoded check below, not the generic JSON cap, enforces the limit.
	maxGoogleMIMEJSONResponse = maxGoogleMIMEResponse*4/3 + 1<<20
	defaultQuarantineLabel    = "MailHook/Quarantine"
	cursorPrefix              = "mhg1:"
)

var ErrHistoryExpired = errors.New("gmail history cursor expired")

type Config struct {
	ServiceAccountEmail string
	PrivateKeyPEM       string
	PrivateKeyID        string
	TokenURL            string
	GmailBaseURL        string
	TopicName           string
	QuarantineLabelName string
	TestMailbox         string
	HTTPClient          *http.Client
}

type tokenState struct {
	AccessToken string
	ExpiresAt   time.Time
}

type Client struct {
	cfg      Config
	http     *http.Client
	key      *rsa.PrivateKey
	tokenMu  sync.Mutex
	tokens   map[string]tokenState
	healthMu sync.RWMutex
	health   connectors.Health
}

func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.ServiceAccountEmail) == "" {
		return nil, errors.New("google workspace service account email is required")
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = defaultGoogleTokenURL
	}
	if cfg.GmailBaseURL == "" {
		cfg.GmailBaseURL = defaultGmailBaseURL
	}
	if cfg.QuarantineLabelName == "" {
		cfg.QuarantineLabelName = defaultQuarantineLabel
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	for _, raw := range []string{cfg.TokenURL, cfg.GmailBaseURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
			return nil, fmt.Errorf("invalid google endpoint")
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
			return nil, errors.New("google endpoints must use https")
		}
	}
	key, err := parsePrivateKey(cfg.PrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse google private key: %w", err)
	}
	return &Client{cfg: cfg, http: cfg.HTTPClient, key: key, tokens: map[string]tokenState{}, health: connectors.Health{Status: "starting"}}, nil
}

func parsePrivateKey(raw string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("private key is not PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not RSA")
		}
		return rsaKey, rsaKey.Validate()
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return key, key.Validate()
}

func (c *Client) Provider() string            { return connectors.ProviderGoogle }
func (c *Client) Actions() connectors.Actions { return c }
func (c *Client) Close() error                { return nil }
func (c *Client) ListMailboxes(context.Context) ([]connectors.Mailbox, error) {
	return nil, errors.New("google workspace mailbox discovery requires explicit administrator provisioning")
}
func (c *Client) Health() connectors.Health {
	c.healthMu.RLock()
	defer c.healthMu.RUnlock()
	return c.health
}
func (c *Client) setSuccess() {
	c.healthMu.Lock()
	c.health.Status = "healthy"
	c.health.Message = ""
	c.health.LastSuccess = time.Now().UTC()
	c.health.ThrottledUntil = time.Time{}
	c.healthMu.Unlock()
}
func (c *Client) setFailure(err error) {
	c.healthMu.Lock()
	c.health.Status = "degraded"
	c.health.Message = err.Error()
	c.health.LastFailure = time.Now().UTC()
	c.healthMu.Unlock()
}
func (c *Client) setThrottle(until time.Time) {
	c.healthMu.Lock()
	c.health.Status = "throttled"
	c.health.ThrottledUntil = until
	c.healthMu.Unlock()
}

func (c *Client) Test(ctx context.Context) error {
	if strings.TrimSpace(c.cfg.TestMailbox) == "" {
		return nil // key parsing in New is the offline test; manager tests mailboxes during preparation.
	}
	var profile struct {
		EmailAddress string `json:"emailAddress"`
	}
	if err := c.doJSON(ctx, c.cfg.TestMailbox, http.MethodGet, c.userPath(c.cfg.TestMailbox, "profile"), nil, &profile); err != nil {
		return err
	}
	return nil
}

// accessTokenForScopes mints (or reuses) a delegated token for one scope set.
// Tokens are cached per subject *and* scopes: mail sync keeps its gmail.modify
// token while ATO settings polling uses gmail.settings.basic, so a deployment
// that only granted gmail.modify still syncs mail.
func (c *Client) accessTokenForScopes(ctx context.Context, subject, scopes string, force bool) (string, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", errors.New("google delegated subject is required")
	}
	scopes = strings.TrimSpace(scopes)
	if scopes == "" {
		return "", errors.New("google scopes are required")
	}
	cacheKey := subject + "\x00" + scopes
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if state := c.tokens[cacheKey]; !force && state.AccessToken != "" && time.Until(state.ExpiresAt) > 2*time.Minute {
		return state.AccessToken, nil
	}
	now := time.Now().UTC()
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if c.cfg.PrivateKeyID != "" {
		header["kid"] = c.cfg.PrivateKeyID
	}
	claims := map[string]any{
		"iss":   c.cfg.ServiceAccountEmail,
		"sub":   subject,
		"aud":   c.cfg.TokenURL,
		"scope": scopes,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	}
	assertion, err := c.signJWT(header, claims)
	if err != nil {
		return "", err
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		c.setFailure(err)
		return "", fmt.Errorf("google token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body, 1<<20)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", googleError(resp.StatusCode, body)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", errors.New("google token response omitted access_token")
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	c.tokens[cacheKey] = tokenState{AccessToken: out.AccessToken, ExpiresAt: now.Add(time.Duration(out.ExpiresIn) * time.Second)}
	c.setSuccess()
	return out.AccessToken, nil
}

func (c *Client) signJWT(header, claims any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *Client) userPath(mailbox, suffix string) string {
	return strings.TrimRight(c.cfg.GmailBaseURL, "/") + "/users/" + url.PathEscape(mailbox) + "/" + strings.TrimLeft(suffix, "/")
}

func (c *Client) doJSON(ctx context.Context, subject, method, endpoint string, body any, out any) error {
	return c.doJSONLimit(ctx, subject, method, endpoint, body, out, maxGoogleJSONResponse)
}

// doSettingsJSON performs a Gmail settings call with gmail.settings.basic
// instead of the mail-scoped gmail.modify token.
func (c *Client) doSettingsJSON(ctx context.Context, subject, method, endpoint string, out any) error {
	return c.doJSONScoped(ctx, subject, method, endpoint, nil, out, maxGoogleJSONResponse, gmailSettingsBasicScope)
}

// doJSONLimit is doJSON with an explicit response cap for endpoints whose
// payload legitimately exceeds the generic JSON limit, such as raw MIME.
func (c *Client) doJSONLimit(ctx context.Context, subject, method, endpoint string, body any, out any, limit int64) error {
	return c.doJSONScoped(ctx, subject, method, endpoint, body, out, limit, gmailModifyScope)
}

func (c *Client) doJSONScoped(ctx context.Context, subject, method, endpoint string, body any, out any, limit int64, scopes string) error {
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	for attempt := 0; attempt < 4; attempt++ {
		token, err := c.accessTokenForScopes(ctx, subject, scopes, attempt > 0)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(encoded))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			c.setFailure(err)
			return err
		}
		data, readErr := readLimited(resp.Body, limit)
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(data) != 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return fmt.Errorf("decode google response: %w", err)
				}
			}
			c.setSuccess()
			return nil
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			delay := retryDelay(resp.Header.Get("Retry-After"), attempt)
			c.setThrottle(time.Now().UTC().Add(delay))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			continue
		}
		if resp.StatusCode == http.StatusNotFound && strings.Contains(endpoint, "/history") {
			return ErrHistoryExpired
		}
		return googleError(resp.StatusCode, data)
	}
	return errors.New("google request retry budget exhausted")
}

func retryDelay(raw string, attempt int) time.Duration {
	if sec, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && sec > 0 && sec <= 300 {
		return time.Duration(sec) * time.Second
	}
	return time.Duration(1<<min(attempt, 5)) * time.Second
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("google response exceeds %d bytes", limit)
	}
	return b, nil
}

// APIError is a non-2xx Google API response. Error text matches the historical
// formatted errors; ATO settings polling inspects Status to degrade on 403.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("google api status %d: %s", e.Status, e.Message)
}

func googleError(status int, body []byte) error {
	var envelope struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &envelope)
	message := strings.TrimSpace(envelope.Error.Message)
	if message == "" {
		message = strings.TrimSpace(string(body))
	}
	if len(message) > 1024 {
		message = message[:1024]
	}
	return &APIError{Status: status, Message: message}
}

type cursorState struct {
	Mode        string `json:"m"`
	PageToken   string `json:"p,omitempty"`
	HistoryID   string `json:"h,omitempty"`
	NextHistory string `json:"n,omitempty"`
}

func encodeCursor(state cursorState) string {
	b, _ := json.Marshal(state)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}
func decodeCursor(raw string) cursorState {
	if !strings.HasPrefix(raw, cursorPrefix) {
		return cursorState{Mode: "history", HistoryID: raw}
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, cursorPrefix))
	if err != nil {
		return cursorState{}
	}
	var state cursorState
	_ = json.Unmarshal(b, &state)
	return state
}

func (c *Client) Sync(ctx context.Context, mailbox connectors.Mailbox, cursor string) (connectors.SyncPage, error) {
	if strings.TrimSpace(mailbox.Address) == "" {
		return connectors.SyncPage{}, errors.New("gmail mailbox address is required")
	}
	state := decodeCursor(cursor)
	if cursor == "" || state.Mode == "initial" {
		return c.initialSync(ctx, mailbox, state)
	}
	return c.historySync(ctx, mailbox, state)
}

func (c *Client) initialSync(ctx context.Context, mailbox connectors.Mailbox, state cursorState) (connectors.SyncPage, error) {
	if state.HistoryID == "" {
		var profile struct {
			HistoryID string `json:"historyId"`
		}
		if err := c.doJSON(ctx, mailbox.Address, http.MethodGet, c.userPath(mailbox.Address, "profile"), nil, &profile); err != nil {
			return connectors.SyncPage{}, err
		}
		state.HistoryID = profile.HistoryID
	}
	q := url.Values{}
	q.Set("labelIds", "INBOX")
	q.Set("maxResults", "500")
	if !mailbox.SyncFrom.IsZero() {
		q.Set("q", "after:"+strconv.FormatInt(mailbox.SyncFrom.Unix(), 10))
	}
	if state.PageToken != "" {
		q.Set("pageToken", state.PageToken)
	}
	var out struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := c.doJSON(ctx, mailbox.Address, http.MethodGet, c.userPath(mailbox.Address, "messages")+"?"+q.Encode(), nil, &out); err != nil {
		return connectors.SyncPage{}, err
	}
	page := connectors.SyncPage{Messages: make([]connectors.MessageMetadata, 0, len(out.Messages))}
	for _, msg := range out.Messages {
		if msg.ID != "" {
			page.Messages = append(page.Messages, connectors.MessageMetadata{ExternalID: msg.ID, FolderID: "INBOX"})
		}
	}
	if out.NextPageToken != "" {
		page.NextCursor = encodeCursor(cursorState{Mode: "initial", PageToken: out.NextPageToken, HistoryID: state.HistoryID})
		return page, nil
	}
	page.NextCursor = state.HistoryID
	page.Complete = true
	return page, nil
}

func (c *Client) historySync(ctx context.Context, mailbox connectors.Mailbox, state cursorState) (connectors.SyncPage, error) {
	if state.HistoryID == "" {
		return c.initialSync(ctx, mailbox, cursorState{Mode: "initial"})
	}
	q := url.Values{}
	q.Set("startHistoryId", state.HistoryID)
	q.Add("historyTypes", "messageAdded")
	q.Set("labelId", "INBOX")
	q.Set("maxResults", "500")
	if state.PageToken != "" {
		q.Set("pageToken", state.PageToken)
	}
	var out struct {
		History []struct {
			MessagesAdded []struct {
				Message struct {
					ID       string   `json:"id"`
					LabelIDs []string `json:"labelIds"`
				} `json:"message"`
			} `json:"messagesAdded"`
		} `json:"history"`
		NextPageToken string `json:"nextPageToken"`
		HistoryID     string `json:"historyId"`
	}
	if err := c.doJSON(ctx, mailbox.Address, http.MethodGet, c.userPath(mailbox.Address, "history")+"?"+q.Encode(), nil, &out); err != nil {
		return connectors.SyncPage{}, err
	}
	seen := map[string]struct{}{}
	page := connectors.SyncPage{}
	for _, h := range out.History {
		for _, added := range h.MessagesAdded {
			id := added.Message.ID
			if id == "" {
				continue
			}
			inbox := len(added.Message.LabelIDs) == 0
			for _, label := range added.Message.LabelIDs {
				if label == "INBOX" {
					inbox = true
				}
			}
			if !inbox {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			page.Messages = append(page.Messages, connectors.MessageMetadata{ExternalID: id, FolderID: "INBOX"})
		}
	}
	nextHistory := out.HistoryID
	if nextHistory == "" {
		nextHistory = state.NextHistory
	}
	if out.NextPageToken != "" {
		page.NextCursor = encodeCursor(cursorState{Mode: "history", HistoryID: state.HistoryID, PageToken: out.NextPageToken, NextHistory: nextHistory})
		return page, nil
	}
	if nextHistory == "" {
		nextHistory = state.HistoryID
	}
	page.NextCursor = nextHistory
	page.Complete = true
	return page, nil
}

func (c *Client) FetchMessage(ctx context.Context, mailbox connectors.Mailbox, externalID string) ([]byte, error) {
	endpoint := c.userPath(mailbox.Address, "messages/"+url.PathEscape(externalID)) + "?format=raw"
	var out struct {
		Raw string `json:"raw"`
	}
	if err := c.doJSONLimit(ctx, mailbox.Address, http.MethodGet, endpoint, nil, &out, maxGoogleMIMEJSONResponse); err != nil {
		return nil, err
	}
	if out.Raw == "" {
		return nil, errors.New("gmail raw message is empty")
	}
	raw, err := base64.RawURLEncoding.DecodeString(out.Raw)
	if err != nil {
		return nil, fmt.Errorf("decode gmail raw message: %w", err)
	}
	if int64(len(raw)) > maxGoogleMIMEResponse {
		return nil, errors.New("gmail MIME exceeds configured hard limit")
	}
	return raw, nil
}

func (c *Client) EnsureLabel(ctx context.Context, mailbox, name string) (string, error) {
	var list struct {
		Labels []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"labels"`
	}
	if err := c.doJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "labels"), nil, &list); err != nil {
		return "", err
	}
	for _, label := range list.Labels {
		if strings.EqualFold(label.Name, name) {
			return label.ID, nil
		}
	}
	var created struct {
		ID string `json:"id"`
	}
	body := map[string]any{"name": name, "messageListVisibility": "show", "labelListVisibility": "labelShow"}
	if err := c.doJSON(ctx, mailbox, http.MethodPost, c.userPath(mailbox, "labels"), body, &created); err != nil {
		return "", err
	}
	if created.ID == "" {
		return "", errors.New("gmail label creation omitted id")
	}
	return created.ID, nil
}

func (c *Client) modifyLabels(ctx context.Context, ref connectors.MessageRef, add, remove []string) error {
	body := map[string]any{"addLabelIds": add, "removeLabelIds": remove}
	return c.doJSON(ctx, ref.MailboxAddress, http.MethodPost, c.userPath(ref.MailboxAddress, "messages/"+url.PathEscape(ref.ExternalID)+"/modify"), body, nil)
}
func (c *Client) MoveToQuarantine(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	if ref.QuarantineFolderID == "" {
		return ref, errors.New("gmail quarantine label id is missing")
	}
	if err := c.modifyLabels(ctx, ref, []string{ref.QuarantineFolderID}, []string{"INBOX"}); err != nil {
		return ref, err
	}
	ref.FolderID = ref.QuarantineFolderID
	return ref, nil
}
func (c *Client) ReleaseToInbox(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	remove := []string{}
	if ref.QuarantineFolderID != "" {
		remove = append(remove, ref.QuarantineFolderID)
	}
	if err := c.modifyLabels(ctx, ref, []string{"INBOX"}, remove); err != nil {
		return ref, err
	}
	ref.FolderID = "INBOX"
	return ref, nil
}
func (c *Client) DeleteMessage(ctx context.Context, ref connectors.MessageRef) error {
	return c.doJSON(ctx, ref.MailboxAddress, http.MethodPost, c.userPath(ref.MailboxAddress, "messages/"+url.PathEscape(ref.ExternalID)+"/trash"), nil, nil)
}
func (c *Client) FlagMessage(ctx context.Context, ref connectors.MessageRef) error {
	return c.modifyLabels(ctx, ref, []string{"STARRED"}, nil)
}
func (c *Client) BulkReleaseToInbox(ctx context.Context, refs []connectors.MessageRef) error {
	for _, r := range refs {
		if _, err := c.ReleaseToInbox(ctx, r); err != nil {
			return err
		}
	}
	return nil
}
func (c *Client) BulkDeleteMessages(ctx context.Context, refs []connectors.MessageRef) error {
	for _, r := range refs {
		if err := c.DeleteMessage(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

type WatchResponse struct {
	HistoryID  string `json:"historyId"`
	Expiration string `json:"expiration"`
}

func (w WatchResponse) Expiry() time.Time {
	ms, err := strconv.ParseInt(strings.TrimSpace(w.Expiration), 10, 64)
	if err != nil || ms <= 0 {
		// time.UnixMilli(0) is 1970, not the zero time, so an unparsable or
		// empty expiration must be normalized to time.Time{} for IsZero guards.
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}
func (c *Client) Watch(ctx context.Context, mailbox string) (WatchResponse, error) {
	if c.cfg.TopicName == "" {
		return WatchResponse{}, errors.New("google pub/sub topic is not configured")
	}
	body := map[string]any{"topicName": c.cfg.TopicName, "labelIds": []string{"INBOX"}, "labelFilterBehavior": "INCLUDE"}
	var out WatchResponse
	if err := c.doJSON(ctx, mailbox, http.MethodPost, c.userPath(mailbox, "watch"), body, &out); err != nil {
		return WatchResponse{}, err
	}
	if out.HistoryID == "" || out.Expiry().IsZero() {
		return WatchResponse{}, errors.New("gmail watch response is incomplete")
	}
	return out, nil
}
func (c *Client) StopWatch(ctx context.Context, mailbox string) error {
	return c.doJSON(ctx, mailbox, http.MethodPost, c.userPath(mailbox, "stop"), nil, nil)
}

func (c *Client) TopicName() string { return c.cfg.TopicName }

// Account-takeover (ATO) settings primitives.
//
// Required Gmail scopes (authorized for the service account client id through
// domain-wide delegation):
//   - gmail.settings.basic: read forwarding addresses, auto-forwarding,
//     filters, send-as, POP and IMAP settings.
//   - gmail.settings.sharing only if an operator later adds/edits forwarding
//     addresses; this package only reads them.
//
// A 403 (scope not delegated, or an admin policy that blocks the settings API)
// is returned as *APIError so the ATO poller can record a "forbidden" health
// state instead of crashing the connector.

// ForwardingAddress is one Gmail forwarding address registered on a mailbox.
type ForwardingAddress struct {
	ForwardingEmail    string `json:"forwardingEmail"`
	VerificationStatus string `json:"verificationStatus"`
}

// AutoForwarding is the mailbox-wide Gmail auto-forward setting.
type AutoForwarding struct {
	Enabled      bool   `json:"enabled"`
	EmailAddress string `json:"emailAddress"`
	Disposition  string `json:"disposition"` // leaveInInbox | archive | trash | markRead
}

// FilterCriteria is the matching half of a Gmail filter.
type FilterCriteria struct {
	From          string `json:"from"`
	To            string `json:"to"`
	Subject       string `json:"subject"`
	Query         string `json:"query"`
	NegatedQuery  string `json:"negatedQuery"`
	HasAttachment bool   `json:"hasAttachment"`
}

// FilterAction is the acting half of a Gmail filter.
type FilterAction struct {
	AddLabelIDs    []string `json:"addLabelIds"`
	RemoveLabelIDs []string `json:"removeLabelIds"`
	Forward        string   `json:"forward"`
	Trash          bool     `json:"trash"`
}

// Filter is one Gmail filter.
type Filter struct {
	ID       string         `json:"id"`
	Criteria FilterCriteria `json:"criteria"`
	Action   FilterAction   `json:"action"`
}

// SendAs is one Gmail send-as identity.
type SendAs struct {
	SendAsEmail        string `json:"sendAsEmail"`
	DisplayName        string `json:"displayName"`
	IsPrimary          bool   `json:"isPrimary"`
	IsDefault          bool   `json:"isDefault"`
	TreatAsAlias       bool   `json:"treatAsAlias"`
	VerificationStatus string `json:"verificationStatus"`
}

// POPIMAPSettings is the Gmail POP or IMAP access setting.
type POPIMAPSettings struct {
	Enabled      bool   `json:"enabled"`
	AccessWindow string `json:"accessWindow"`
	Disposition  string `json:"disposition"`
}

// ListForwardingAddresses returns the forwarding addresses registered on a
// mailbox (verified or pending).
func (c *Client) ListForwardingAddresses(ctx context.Context, mailbox string) ([]ForwardingAddress, error) {
	var out struct {
		ForwardingAddresses []ForwardingAddress `json:"forwardingAddresses"`
	}
	if err := c.doSettingsJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "settings/forwardingAddresses"), &out); err != nil {
		return nil, err
	}
	return out.ForwardingAddresses, nil
}

// GetAutoForwarding returns the mailbox-wide auto-forwarding configuration.
func (c *Client) GetAutoForwarding(ctx context.Context, mailbox string) (AutoForwarding, error) {
	var out AutoForwarding
	if err := c.doSettingsJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "settings/autoForwarding"), &out); err != nil {
		return AutoForwarding{}, err
	}
	return out, nil
}

// ListFilters returns every Gmail filter of a mailbox.
func (c *Client) ListFilters(ctx context.Context, mailbox string) ([]Filter, error) {
	var out struct {
		Filter []Filter `json:"filter"`
	}
	if err := c.doSettingsJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "settings/filters"), &out); err != nil {
		return nil, err
	}
	return out.Filter, nil
}

// ListSendAs returns every send-as identity of a mailbox.
func (c *Client) ListSendAs(ctx context.Context, mailbox string) ([]SendAs, error) {
	var out struct {
		SendAs []SendAs `json:"sendAs"`
	}
	if err := c.doSettingsJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "settings/sendAs"), &out); err != nil {
		return nil, err
	}
	return out.SendAs, nil
}

// GetPOPSettings returns the POP access configuration of a mailbox.
func (c *Client) GetPOPSettings(ctx context.Context, mailbox string) (POPIMAPSettings, error) {
	var out POPIMAPSettings
	if err := c.doSettingsJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "settings/pop"), &out); err != nil {
		return POPIMAPSettings{}, err
	}
	return out, nil
}

// GetIMAPSettings returns the IMAP access configuration of a mailbox.
func (c *Client) GetIMAPSettings(ctx context.Context, mailbox string) (POPIMAPSettings, error) {
	var out POPIMAPSettings
	if err := c.doSettingsJSON(ctx, mailbox, http.MethodGet, c.userPath(mailbox, "settings/imap"), &out); err != nil {
		return POPIMAPSettings{}, err
	}
	return out, nil
}
