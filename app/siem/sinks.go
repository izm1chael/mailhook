package siem

import (
	"context"
	"fmt"
)

// Sink is one destination for exported events.
type Sink interface {
	Name() string
	Send(ctx context.Context, ev Event) error
}

// newSinks constructs every configured destination. Config.Validate has
// already rejected unknown names and missing endpoints.
func newSinks(cfg Config) ([]Sink, error) {
	sinks := make([]Sink, 0, len(cfg.Sinks))
	for _, name := range cfg.Sinks {
		switch name {
		case "webhook":
			sinks = append(sinks, newWebhookSink(cfg))
		case "syslog":
			sinks = append(sinks, newSyslogSink(cfg, false))
		case "cef":
			sinks = append(sinks, newSyslogSink(cfg, true))
		default:
			return nil, fmt.Errorf("siem: unknown sink %q", name)
		}
	}
	return sinks, nil
}
