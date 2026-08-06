package microsoft365

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

type Subscription struct {
	ID                       string    `json:"id"`
	Resource                 string    `json:"resource"`
	ChangeType               string    `json:"changeType"`
	ClientState              string    `json:"clientState,omitempty"`
	NotificationURL          string    `json:"notificationUrl"`
	LifecycleNotificationURL string    `json:"lifecycleNotificationUrl,omitempty"`
	ExpirationDateTime       time.Time `json:"expirationDateTime"`
}

func (c *Client) CreateSubscription(ctx context.Context, mailboxExternalID string, expires time.Time) (Subscription, error) {
	if c.cfg.NotificationURL == "" {
		return Subscription{}, fmt.Errorf("notification url is required")
	}
	if c.cfg.ClientState == "" {
		return Subscription{}, fmt.Errorf("client state is required")
	}
	req := Subscription{
		Resource:                 "users/" + url.PathEscape(mailboxExternalID) + "/mailFolders('inbox')/messages",
		ChangeType:               "created",
		ClientState:              c.cfg.ClientState,
		NotificationURL:          c.cfg.NotificationURL,
		LifecycleNotificationURL: c.cfg.LifecycleURL,
		ExpirationDateTime:       expires.UTC(),
	}
	_, body, err := c.do(ctx, http.MethodPost, c.graphURL("subscriptions"), req, "application/json")
	if err != nil {
		return Subscription{}, err
	}
	var out Subscription
	if err := json.Unmarshal(body, &out); err != nil {
		return Subscription{}, fmt.Errorf("decode subscription: %w", err)
	}
	return out, nil
}

func (c *Client) RenewSubscription(ctx context.Context, id string, expires time.Time) (Subscription, error) {
	endpoint := c.graphURL("subscriptions/" + url.PathEscape(id))
	_, body, err := c.do(ctx, http.MethodPatch, endpoint, map[string]time.Time{"expirationDateTime": expires.UTC()}, "application/json")
	if err != nil {
		return Subscription{}, err
	}
	var out Subscription
	if err := json.Unmarshal(body, &out); err != nil {
		return Subscription{}, err
	}
	return out, nil
}

func (c *Client) DeleteSubscription(ctx context.Context, id string) error {
	_, _, err := c.do(ctx, http.MethodDelete, c.graphURL("subscriptions/"+url.PathEscape(id)), nil, "")
	return err
}
