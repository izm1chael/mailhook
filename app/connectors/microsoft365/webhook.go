package microsoft365

import "time"

type NotificationCollection struct {
	Value []Notification `json:"value"`
}

type Notification struct {
	SubscriptionID                 string    `json:"subscriptionId"`
	ClientState                    string    `json:"clientState"`
	ChangeType                     string    `json:"changeType,omitempty"`
	LifecycleEvent                 string    `json:"lifecycleEvent,omitempty"`
	Resource                       string    `json:"resource"`
	TenantID                       string    `json:"tenantId"`
	SubscriptionExpirationDateTime time.Time `json:"subscriptionExpirationDateTime"`
	ResourceData                   struct {
		ID        string `json:"id"`
		ODataID   string `json:"@odata.id"`
		ODataType string `json:"@odata.type"`
	} `json:"resourceData"`
}
