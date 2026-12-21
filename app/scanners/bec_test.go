package scanners

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func newTestBEC() *BEC {
	return NewBEC(hotConfig(config.Hot{BECEnabled: true, BECScoreThreshold: 20}))
}

func becTokens(t *testing.T, r pipeline.ScanResult) []string {
	t.Helper()
	if len(r.Matches) == 0 {
		return nil
	}
	var signals []BECSignal
	if err := json.Unmarshal(r.Matches, &signals); err != nil {
		t.Fatalf("decode BEC matches: %v", err)
	}
	tokens := make([]string, 0, len(signals))
	for _, signal := range signals {
		tokens = append(tokens, signal.Type)
	}
	return tokens
}

func wantTokens(t *testing.T, got []string, want ...string) {
	t.Helper()
	set := make(map[string]bool, len(got))
	for _, token := range got {
		set[token] = true
	}
	for _, token := range want {
		if !set[token] {
			t.Errorf("missing token %q in %v", token, got)
		}
	}
}

func TestBECBodyCases(t *testing.T) {
	tests := []struct {
		name        string
		email       pipeline.Email
		wantVerdict string
		wantTokens  []string
	}{
		{
			name: "payment change with urgency secrecy and authority",
			email: pipeline.Email{
				FromAddress:     "cfo@example.com",
				FromDisplayName: "Chief Financial Officer",
				TextBody:        "Hi, this is the CFO. Please urgently update our bank account details for the pending invoice payment. Use the new account number for the wire transfer and keep this confidential.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_payment_change", "bec_bank_detail_request", "bec_urgency", "bec_secrecy", "bec_authority_claim"},
		},
		{
			name: "gift card request",
			email: pipeline.Email{
				FromAddress: "boss@example.com",
				TextBody:    "I'm stuck in a meeting and need you to buy 5 gift cards for the team. Send me the codes asap. Don't tell anyone.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_gift_card", "bec_urgency", "bec_secrecy"},
		},
		{
			name: "credential harvest",
			email: pipeline.Email{
				FromAddress: "it@example.com",
				TextBody:    "Your mailbox password will expire today. Click here to sign in and verify your account immediately.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_credential_request", "bec_urgency"},
		},
		{
			name: "payroll diversion",
			email: pipeline.Email{
				FromAddress: "hr@example.com",
				TextBody:    "Please update the direct deposit information for payroll to the new bank account.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_payroll_diversion", "bec_bank_detail_request"},
		},
		{
			name: "display name claims another address",
			email: pipeline.Email{
				FromAddress:     "attacker@evil.test",
				FromDisplayName: "security@example.com",
				TextBody:        "Routine notice.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_display_name_mismatch"},
		},
		{
			name: "thread signals",
			email: pipeline.Email{
				FromAddress:                "alice@example.com",
				ThreadFirstContact:         true,
				ThreadFabricatedReferences: true,
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_thread_first_contact", "bec_thread_fabricated_reference"},
		},
		{
			name: "html body is stripped",
			email: pipeline.Email{
				FromAddress: "accounts@example.com",
				HTMLBody:    `<html><body><style>.x{color:red}</style><p>URGENT: please update the bank account number for the wire transfer.</p></body></html>`,
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_payment_change", "bec_bank_detail_request", "bec_urgency"},
		},
		{
			name: "homoglyph obfuscation",
			email: pipeline.Email{
				FromAddress: "billing@example.com",
				TextBody:    "plеаsе updаtе the bаnk аccount number", // Cyrillic е/а
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_bank_detail_request"},
		},
		{
			name: "spaced letters",
			email: pipeline.Email{
				FromAddress: "billing@example.com",
				TextBody:    "p l e a s e u p d a t e t h e b a n k a c c o u n t n u m b e r",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_bank_detail_request"},
		},
		{
			name: "all caps still matches",
			email: pipeline.Email{
				FromAddress: "it@example.com",
				TextBody:    "THIS IS THE CEO. CLICK HERE TO SIGN IN AND VERIFY YOUR PASSWORD IMMEDIATELY.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"bec_credential_request", "bec_urgency", "bec_authority_claim"},
		},
		{
			name: "marketing newsletter is not BEC",
			email: pipeline.Email{
				FromAddress: "news@example.com",
				TextBody:    "The CEO announced record earnings today. Read the full invoice payment report on our website.",
			},
			wantVerdict: "clean",
		},
		{
			name: "ordinary invoice is not BEC",
			email: pipeline.Email{
				FromAddress: "billing@vendor.example",
				TextBody:    "Please find attached invoice 42 for $500. Payment is due within 30 days.",
			},
			wantVerdict: "clean",
		},
		{
			name: "bank statement notice is not BEC",
			email: pipeline.Email{
				FromAddress: "bank@example.com",
				TextBody:    "Your monthly bank statement is ready. Log in to view it.",
			},
			wantVerdict: "clean",
		},
		{
			name: "password manager article is not BEC",
			email: pipeline.Email{
				FromAddress: "news@example.com",
				TextBody:    "Password managers keep your credentials safe. Read our 2026 guide.",
			},
			wantVerdict: "clean",
		},
		{
			name: "shipping notice is not BEC",
			email: pipeline.Email{
				FromAddress: "ship@example.com",
				TextBody:    "Your package will arrive today. Track it here.",
			},
			wantVerdict: "clean",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			email := tc.email
			r := newTestBEC().Scan(context.Background(), &email)
			if r.Verdict != tc.wantVerdict {
				t.Fatalf("verdict = %q, want %q (score %.0f, detail %q)", r.Verdict, tc.wantVerdict, r.Score, r.Detail)
			}
			if len(tc.wantTokens) > 0 {
				wantTokens(t, becTokens(t, r), tc.wantTokens...)
			}
			if len([]rune(r.Detail)) > becMaxDetailRunes+1 {
				t.Errorf("detail is not bounded: %d runes", len([]rune(r.Detail)))
			}
		})
	}
}

func TestBECDisabled(t *testing.T) {
	s := NewBEC(hotConfig(config.Hot{BECEnabled: false}))
	r := s.Scan(context.Background(), &pipeline.Email{TextBody: "urgent wire transfer bank account"})
	if r.Verdict != "skip" {
		t.Fatalf("disabled scanner verdict = %q, want skip", r.Verdict)
	}
}

func TestBECThreadFieldsOnly(t *testing.T) {
	r := newTestBEC().Scan(context.Background(), &pipeline.Email{
		FromAddress:           "alice@example.com",
		ThreadFirstContact:    true,
		ThreadSubjectMismatch: true,
	})
	if r.Verdict != "suspicious" || r.Score < 18 {
		t.Fatalf("two thread signals should surface the message: %+v", r)
	}
}

// BenchmarkBEC20MB measures the scan cost on a ~20 MB body; the detector is a
// single tokenization pass so it must stay well below the stage timeout.
func BenchmarkBEC20MB(b *testing.B) {
	line := "Please review the quarterly report and contact the team if you have questions. "
	body := strings.Repeat(line, (20*1024*1024)/len(line))
	email := &pipeline.Email{TextBody: body}
	s := newTestBEC()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Scan(context.Background(), email)
	}
}

// hotConfig returns a Config carrying the given hot snapshot.
func hotConfig(h config.Hot, mutate ...func(*config.Config)) *config.Config {
	cfg := &config.Config{}
	cfg.Publish(&h)
	for _, m := range mutate {
		m(cfg)
	}
	return cfg
}
