package scanners

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func headerAnomalySignals(t *testing.T, r pipeline.ScanResult) map[string]string {
	t.Helper()
	signals := make(map[string]string)
	if len(r.Matches) == 0 {
		return signals
	}
	var parsed []HeaderAnomalySignal
	if err := json.Unmarshal(r.Matches, &parsed); err != nil {
		t.Fatalf("matches are not []HeaderAnomalySignal: %v (%s)", err, r.Matches)
	}
	for _, signal := range parsed {
		if signal.Type == "" {
			t.Fatalf("signal has empty type: %+v", signal)
		}
		signals[signal.Type] = signal.Detail
	}
	return signals
}

func scanHeaderAnomaly(t *testing.T, email *pipeline.Email) pipeline.ScanResult {
	t.Helper()
	r := NewHeaderAnomaly(nil).Scan(context.Background(), email)
	if r.Scanner != "headeranomaly" {
		t.Fatalf("Scanner = %q, want headeranomaly", r.Scanner)
	}
	return r
}

func normalReceived(now time.Time) []pipeline.ReceivedHop {
	return []pipeline.ReceivedHop{
		{
			Raw:  "from mx2.example.com (mx2.example.com [8.8.8.8]) by inbox.example.com; " + now.Add(-time.Hour).Format(time.RFC1123Z),
			From: "mx2.example.com", By: "inbox.example.com",
			IPs: []net.IP{net.ParseIP("8.8.8.8")}, Date: now.Add(-time.Hour),
		},
		{
			Raw:  "from mx1.example.com (mx1.example.com [1.1.1.1]) by mx2.example.com; " + now.Add(-2*time.Hour).Format(time.RFC1123Z),
			From: "mx1.example.com", By: "mx2.example.com",
			IPs: []net.IP{net.ParseIP("1.1.1.1")}, Date: now.Add(-2 * time.Hour),
		},
	}
}

func TestHeaderAnomalyCases(t *testing.T) {
	now := time.Now()
	base := func() *pipeline.Email {
		return &pipeline.Email{
			FromAddress:     "alice@example.com",
			FromDomain:      "example.com",
			ReturnPath:      "<bounce@example.com>",
			MessageIDDomain: "mail.example.com",
			Date:            now.Add(-time.Hour),
			Received:        normalReceived(now),
			AuthServIDs:     []string{"mx.example.com"},
		}
	}
	tests := []struct {
		name   string
		mutate func(*pipeline.Email)
		want   string
	}{
		{name: "clean chain"},
		{
			name:   "return path mismatch",
			mutate: func(e *pipeline.Email) { e.ReturnPath = "<bounce@other.test>" },
			want:   "header_return_path_mismatch",
		},
		{
			name:   "return path subdomain is aligned",
			mutate: func(e *pipeline.Email) { e.ReturnPath = "<bounce@mail.example.com>" },
		},
		{
			name:   "empty bounce return path ignored",
			mutate: func(e *pipeline.Email) { e.ReturnPath = "<>" },
		},
		{
			name:   "message id mismatch",
			mutate: func(e *pipeline.Email) { e.MessageIDDomain = "unrelated.test" },
			want:   "header_message_id_mismatch",
		},
		{
			name: "private relay hop",
			mutate: func(e *pipeline.Email) {
				e.Received[1].IPs = []net.IP{net.ParseIP("192.168.1.5")}
			},
			want: "header_received_private_ip",
		},
		{
			name: "loopback hop",
			mutate: func(e *pipeline.Email) {
				e.Received[0].IPs = []net.IP{net.ParseIP("127.0.0.1")}
			},
			want: "header_received_private_ip",
		},
		{
			name: "non-monotonic chain",
			mutate: func(e *pipeline.Email) {
				e.Received[0].Date = now.Add(-3 * time.Hour)
				e.Received[1].Date = now.Add(-time.Hour)
			},
			want: "header_received_nonmonotonic",
		},
		{
			name:   "future-dated hop",
			mutate: func(e *pipeline.Email) { e.Received[0].Date = now.Add(48 * time.Hour) },
			want:   "header_received_future",
		},
		{
			name:   "missing received chain",
			mutate: func(e *pipeline.Email) { e.Received = nil },
			want:   "header_received_missing",
		},
		{
			name:   "multiple authserv ids",
			mutate: func(e *pipeline.Email) { e.AuthServIDs = []string{"mx.example.com", "forged.example.net"} },
			want:   "header_authserv_multiple",
		},
		{
			name:   "date far ahead of received",
			mutate: func(e *pipeline.Email) { e.Date = now.Add(48 * time.Hour) },
			want:   "header_date_skew",
		},
		{
			name:   "date far behind received",
			mutate: func(e *pipeline.Email) { e.Date = now.Add(-30 * 24 * time.Hour) },
			want:   "header_date_skew",
		},
		{
			name:   "helo not aligned with envelope",
			mutate: func(e *pipeline.Email) { e.Received[1].From = "weird-host.test" },
			want:   "header_received_helo_mismatch",
		},
		{
			name: "garbage hop does not panic or signal",
			mutate: func(e *pipeline.Email) {
				e.Received = []pipeline.ReceivedHop{{Raw: "\x00garbage ((( ;;;"}}
				e.Date = time.Time{}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			email := base()
			if tc.mutate != nil {
				tc.mutate(email)
			}
			r := scanHeaderAnomaly(t, email)
			signals := headerAnomalySignals(t, r)
			if tc.want == "" {
				if r.Verdict != "clean" || len(signals) != 0 {
					t.Fatalf("expected clean, got %q with signals %v", r.Verdict, signals)
				}
				return
			}
			if r.Verdict != "suspicious" {
				t.Fatalf("verdict = %q, want suspicious (%v)", r.Verdict, signals)
			}
			if _, ok := signals[tc.want]; !ok {
				t.Fatalf("signals = %v, missing %q", signals, tc.want)
			}
			if r.Score <= 0 || r.Score > 100 {
				t.Fatalf("score = %v, want (0,100]", r.Score)
			}
		})
	}
}

func TestHeaderAnomalyDisabledAndCancelled(t *testing.T) {
	s := NewHeaderAnomaly(nil)
	s.SetEnabled(false)
	if s.IsEnabled() {
		t.Fatal("IsEnabled = true after SetEnabled(false)")
	}
	if r := s.Scan(context.Background(), &pipeline.Email{}); r.Verdict != "skip" {
		t.Fatalf("disabled verdict = %q, want skip", r.Verdict)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := NewHeaderAnomaly(nil).Scan(ctx, &pipeline.Email{}); r.Verdict != "skip" {
		t.Fatalf("cancelled verdict = %q, want skip", r.Verdict)
	}
}

func TestHeaderAnomalyRespectsConfig(t *testing.T) {
	if NewHeaderAnomaly(&config.Config{HeaderAnomalyEnabled: false}).IsEnabled() {
		t.Error("scanner is enabled although HeaderAnomalyEnabled is false")
	}
	if !NewHeaderAnomaly(&config.Config{HeaderAnomalyEnabled: true}).IsEnabled() {
		t.Error("scanner is disabled although HeaderAnomalyEnabled is true")
	}
}

func TestHeaderAnomalySingleSignalNeverScoresAsMultiple(t *testing.T) {
	r := scanHeaderAnomaly(t, &pipeline.Email{Received: []pipeline.ReceivedHop{{Raw: "garbage"}}})
	if len(r.Matches) != 0 {
		t.Fatalf("garbage hop produced signals %s", r.Matches)
	}
}
