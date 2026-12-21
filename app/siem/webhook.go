package siem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// webhookSink posts one JSON object per line (JSON Lines) so a receiver can
// stream-parse events. When a secret is configured the request carries the
// same timestamped HMAC scheme as MailHook's other webhooks.
type webhookSink struct {
	url    string
	secret string
	client *http.Client
}

func newWebhookSink(cfg Config) *webhookSink {
	return &webhookSink{
		url:    cfg.WebhookURL,
		secret: cfg.WebhookSecret,
		client: &http.Client{Timeout: cfg.RequestTimeout},
	}
}

func (s *webhookSink) Name() string { return "webhook" }

func (s *webhookSink) Send(ctx context.Context, ev Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal siem event: %w", err)
	}
	body = append(body, '\n')
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "MailHook-SIEM/1")
	if s.secret != "" {
		ts, legacy, timestamped := signPayload(s.secret, body, time.Now())
		req.Header.Set("X-MailHook-Timestamp", ts)
		req.Header.Set("X-MailHook-Signature", legacy)
		req.Header.Set("X-MailHook-Signature-V2", timestamped)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}

// signPayload returns the timestamp and both signature forms. Receivers
// recompute HMAC-SHA256(secret, timestamp + "." + body) for the replay-safe V2
// header; the legacy header signs the body alone. It mirrors
// notify.signNotification so operators verify every webhook the same way.
func signPayload(secret string, body []byte, now time.Time) (timestamp, legacy, timestamped string) {
	timestamp = strconv.FormatInt(now.Unix(), 10)
	legacyMAC := hmac.New(sha256.New, []byte(secret))
	_, _ = legacyMAC.Write(body)
	tsMAC := hmac.New(sha256.New, []byte(secret))
	_, _ = tsMAC.Write([]byte(timestamp))
	_, _ = tsMAC.Write([]byte("."))
	_, _ = tsMAC.Write(body)
	return timestamp,
		"sha256=" + hex.EncodeToString(legacyMAC.Sum(nil)),
		"sha256=" + hex.EncodeToString(tsMAC.Sum(nil))
}
