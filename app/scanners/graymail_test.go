package scanners

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/pipeline"
)

// graymailNewsletter builds a representative opt-in newsletter: list headers,
// an ESP marker, text+html bodies with an unsubscribe link, and (optionally)
// aligned authentication results.
func graymailNewsletter(spf, dkim, dmarc string) pipeline.Email {
	raw := strings.Join([]string{
		"From: Example News <news@example.com>",
		"To: reader@example.net",
		"Subject: Example Weekly Newsletter",
		"List-Unsubscribe: <mailto:unsubscribe@example.com>",
		"List-Id: Example News <news.example.com>",
		"Precedence: bulk",
		"Feedback-ID: 12345:example",
		"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel; b=abc",
		"Content-Type: multipart/alternative; boundary=\"b\"",
		"",
		"Hello subscriber",
	}, "\r\n")
	return pipeline.Email{
		Raw:         []byte(raw),
		FromAddress: "news@example.com",
		FromDomain:  "example.com",
		Subject:     "Example Weekly Newsletter",
		TextBody:    "Hello subscriber. Unsubscribe at https://example.com/unsubscribe",
		HTMLBody:    `<html><body><p>Hello subscriber</p><a href="https://example.com/unsubscribe">unsubscribe</a></body></html>`,
		SPFResult:   spf,
		DKIMResult:  dkim,
		DMARCResult: dmarc,
	}
}

func graymailTokens(t *testing.T, r pipeline.ScanResult) []string {
	t.Helper()
	if len(r.Matches) == 0 {
		return nil
	}
	var signals []GraymailSignal
	if err := json.Unmarshal(r.Matches, &signals); err != nil {
		t.Fatalf("decode graymail matches: %v", err)
	}
	tokens := make([]string, 0, len(signals))
	for _, signal := range signals {
		tokens = append(tokens, signal.Type)
	}
	return tokens
}

func TestGraymailScan(t *testing.T) {
	tests := []struct {
		name        string
		email       pipeline.Email
		wantVerdict string
		wantTokens  []string
		wantAbsent  []string
		wantNoToken bool
		wantScore   float64 // exact when > 0
		minScore    float64
	}{
		{
			name:        "full authenticated newsletter",
			email:       graymailNewsletter("pass", "pass", "pass"),
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_unsubscribe", "graymail_list_id", "graymail_bulk_header", "graymail_esp", "graymail_marketing_body", "graymail_authenticated"},
			wantScore:   100,
		},
		{
			name:        "newsletter without authentication results",
			email:       graymailNewsletter("none", "none", "none"),
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_unsubscribe", "graymail_list_id", "graymail_bulk_header", "graymail_esp", "graymail_marketing_body"},
			wantAbsent:  []string{"graymail_authenticated"},
			minScore:    50,
		},
		{
			name:        "no indicators",
			email:       pipeline.Email{FromAddress: "alice@example.com", Subject: "lunch?"},
			wantVerdict: "clean",
			wantNoToken: true,
			wantScore:   0,
		},
		{
			name:        "auth failure withholds all evidence",
			email:       graymailNewsletter("pass", "pass", "fail"),
			wantVerdict: "clean",
			wantNoToken: true,
			wantScore:   0,
		},
		{
			name: "dangerous attachment withholds",
			email: func() pipeline.Email {
				e := graymailNewsletter("pass", "pass", "pass")
				e.HasExecutable = true
				e.Attachments = []pipeline.Attachment{{Filename: "invoice.exe", IsDangerous: true}}
				return e
			}(),
			wantVerdict: "clean",
			wantNoToken: true,
			wantScore:   0,
		},
		{
			name: "BEC thread mismatch withholds",
			email: func() pipeline.Email {
				e := graymailNewsletter("pass", "pass", "pass")
				e.ThreadReplyToMismatch = true
				return e
			}(),
			wantVerdict: "clean",
			wantNoToken: true,
			wantScore:   0,
		},
		{
			name: "unaligned reply-to withholds",
			email: func() pipeline.Email {
				e := graymailNewsletter("pass", "pass", "pass")
				e.ReplyTo = "collector@other.example"
				return e
			}(),
			wantVerdict: "clean",
			wantNoToken: true,
			wantScore:   0,
		},
		{
			name: "high-risk URL withholds",
			email: func() pipeline.Email {
				e := graymailNewsletter("pass", "pass", "pass")
				e.URLs = []string{"http://192.0.2.10/unsubscribe"}
				return e
			}(),
			wantVerdict: "clean",
			wantNoToken: true,
			wantScore:   0,
		},
		{
			name: "unsubscribe link in HTML only",
			email: pipeline.Email{
				FromAddress: "news@example.com",
				HTMLBody:    `<p>News</p><a href="https://example.com/optout">unsubscribe</a>`,
				DMARCResult: "pass",
			},
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_unsubscribe", "graymail_authenticated"},
		},
		{
			name: "marketing subject",
			email: pipeline.Email{
				FromAddress: "deals@example.com",
				Subject:     "Special offer: 50% off this week",
				DMARCResult: "pass",
			},
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_marketing_body"},
		},
		{
			name: "multipart alternative inferred from text and html",
			email: pipeline.Email{
				FromAddress: "news@example.com",
				TextBody:    "plain",
				HTMLBody:    "<p>html</p>",
				DMARCResult: "pass",
			},
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_marketing_body"},
		},
		{
			name: "ESP domain in DKIM signature",
			email: pipeline.Email{
				Raw:         []byte("DKIM-Signature: v=1; d=mailer.sendgrid.net; s=sel;\r\nSubject: hi\r\n\r\nbody"),
				FromAddress: "brand@example.com",
				FromDomain:  "example.com",
				DMARCResult: "pass",
			},
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_esp"},
		},
		{
			name: "auto-submitted notification",
			email: pipeline.Email{
				Raw:         []byte("Auto-Submitted: auto-generated\r\nSubject: notice\r\n\r\nbody"),
				FromAddress: "system@example.com",
				FromDomain:  "example.com",
				DMARCResult: "pass",
			},
			wantVerdict: "clean",
			wantTokens:  []string{"graymail_bulk_header"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewGraymail()
			r := s.Scan(context.Background(), &tc.email)
			if r.Verdict != tc.wantVerdict {
				t.Fatalf("verdict = %q, want %q (detail %q)", r.Verdict, tc.wantVerdict, r.Detail)
			}
			tokens := graymailTokens(t, r)
			if tc.wantNoToken && len(tokens) != 0 {
				t.Fatalf("expected no graymail tokens, got %v", tokens)
			}
			wantTokens(t, tokens, tc.wantTokens...)
			for _, absent := range tc.wantAbsent {
				for _, token := range tokens {
					if token == absent {
						t.Errorf("unexpected token %q in %v", absent, tokens)
					}
				}
			}
			if tc.wantNoToken && r.Score != 0 {
				t.Errorf("score = %v, want 0 when withheld or empty", r.Score)
			}
			if tc.wantScore > 0 && r.Score != tc.wantScore {
				t.Errorf("score = %v, want %v", r.Score, tc.wantScore)
			}
			if r.Score < tc.minScore {
				t.Errorf("score = %v, want >= %v", r.Score, tc.minScore)
			}
			if r.Score > 100 {
				t.Errorf("score = %v exceeds 100", r.Score)
			}
		})
	}
}

func TestGraymailNeverThreatVerdict(t *testing.T) {
	// Graymail evidence must never surface as a suspicious/malicious verdict:
	// the policy engine would turn it into risk. Even the strongest newsletter
	// stays "clean".
	email := graymailNewsletter("pass", "pass", "pass")
	r := NewGraymail().Scan(context.Background(), &email)
	if r.Verdict != "clean" {
		t.Fatalf("graymail verdict = %q, want clean", r.Verdict)
	}
}

func TestGraymailDisabled(t *testing.T) {
	s := NewGraymail()
	s.SetEnabled(false)
	email := graymailNewsletter("pass", "pass", "pass")
	r := s.Scan(context.Background(), &email)
	if r.Verdict != "skip" {
		t.Fatalf("disabled graymail verdict = %q, want skip", r.Verdict)
	}
}

func TestGraymailContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	email := graymailNewsletter("pass", "pass", "pass")
	r := NewGraymail().Scan(ctx, &email)
	if r.Verdict != "skip" {
		t.Fatalf("cancelled graymail verdict = %q, want skip", r.Verdict)
	}
}

func TestGraymailNilEmail(t *testing.T) {
	r := NewGraymail().Scan(context.Background(), nil)
	if r.Verdict != "clean" {
		t.Fatalf("nil email verdict = %q, want clean", r.Verdict)
	}
}
