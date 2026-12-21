package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/testdb"
	"gorm.io/gorm"
)

// newVendorFraudDB creates a hermetic SQLite database for the history-backed
// vendor fraud cases.
func newVendorFraudDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "vendorfraud.db"))
	if err != nil {
		t.Fatalf("open vendor fraud db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate vendor fraud db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return gdb
}

var vendorScanUID int

// seedVendorScan inserts one prior scan row so PriorCorrespondence sees it.
func seedVendorScan(t *testing.T, gdb *db.DB, org uint, from, messageID string) {
	t.Helper()
	vendorScanUID++
	scan := &db.Scan{
		OrganizationID: org,
		AccountName:    "acct",
		AccountUID:     fmt.Sprintf("acct:INBOX:%d", vendorScanUID),
		IMAPUID:        uint32(vendorScanUID),
		IMAPMailbox:    "INBOX",
		Provider:       "imap",
		MessageID:      messageID,
		From:           from,
		Subject:        "prior correspondence",
		Status:         db.StatusInbox,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(scan).Error }); err != nil {
		t.Fatalf("seed vendor scan: %v", err)
	}
}

func vendorOrgEmail(org uint) pipeline.Email {
	return pipeline.Email{Ref: connectors.MessageRef{OrganizationID: org}}
}

func vendorTokens(t *testing.T, r pipeline.ScanResult) []string {
	t.Helper()
	if len(r.Matches) == 0 {
		return nil
	}
	var signals []VendorFraudSignal
	if err := json.Unmarshal(r.Matches, &signals); err != nil {
		t.Fatalf("decode vendor fraud matches: %v", err)
	}
	tokens := make([]string, 0, len(signals))
	for _, signal := range signals {
		tokens = append(tokens, signal.Type)
	}
	return tokens
}

func vendorHasToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

func TestVendorFraudBodyCases(t *testing.T) {
	tests := []struct {
		name        string
		email       pipeline.Email
		wantVerdict string
		wantTokens  []string
		wantNoToken []string
	}{
		{
			name: "explicit bank change wording",
			email: pipeline.Email{
				FromAddress: "billing@vendor.example",
				TextBody:    "Dear customer, our bank details have changed. Please use the new IBAN DE00 1234 5678 for your next payment.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"vendor_bank_change"},
		},
		{
			name: "new account number near invoice",
			email: pipeline.Email{
				FromAddress: "billing@vendor.example",
				TextBody:    "Please find invoice 778 attached. Our new account number is 12345678, payment due within 14 days.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"vendor_bank_change"},
		},
		{
			name: "freemail invoice",
			email: pipeline.Email{
				FromAddress: "acme.accounts@gmail.com",
				TextBody:    "Please find attached invoice 42 for $500. Payment is due within 30 days.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"vendor_freemail_invoice"},
		},
		{
			name: "display name claims another vendor address",
			email: pipeline.Email{
				FromAddress:     "billing@acme-payments.example",
				FromDisplayName: "Acme Billing <billing@acme.com>",
				TextBody:        "Invoice 9 attached.",
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"vendor_display_name_spoof"},
		},
		{
			name: "legitimate vendor invoice from expected domain",
			email: pipeline.Email{
				FromAddress:     "billing@vendor.example",
				FromDisplayName: "Vendor Billing",
				TextBody:        "Please find invoice 42 attached. Payment is due within 30 days.",
			},
			wantVerdict: "clean",
		},
		{
			name: "invoice attachment mention without a payment ask is clean",
			email: pipeline.Email{
				FromAddress: "billing@vendor.example",
				TextBody:    "Please find the invoice report attached for your records.",
			},
			wantVerdict: "clean",
		},
		{
			name: "newsletter mentioning invoices is not vendor fraud",
			email: pipeline.Email{
				FromAddress: "news@example.com",
				TextBody:    "Record earnings announced. Read the full invoice payment report on our website.",
			},
			wantVerdict: "clean",
		},
		{
			name: "urgency and payment without a vendor signal stays clean",
			email: pipeline.Email{
				FromAddress: "alice@example.com",
				TextBody:    "Urgent: please pay the team lunch immediately, I will reimburse you.",
			},
			wantVerdict: "clean",
		},
		{
			name: "html body is stripped before matching",
			email: pipeline.Email{
				FromAddress: "billing@vendor.example",
				HTMLBody:    `<html><body><style>.x{color:red}</style><p>Our bank details have changed: new <b>IBAN</b> DE00.</p></body></html>`,
			},
			wantVerdict: "suspicious",
			wantTokens:  []string{"vendor_bank_change"},
		},
		{
			name:        "nil organization has no history and no signal",
			email:       pipeline.Email{FromAddress: "billing@vendor.example", TextBody: "Invoice 1, payment due."},
			wantVerdict: "clean",
		},
	}

	s := NewVendorFraud(nil)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			email := tc.email
			r := s.Scan(context.Background(), &email)
			if r.Verdict != tc.wantVerdict {
				t.Fatalf("verdict = %q, want %q (score %.0f, detail %q)", r.Verdict, tc.wantVerdict, r.Score, r.Detail)
			}
			tokens := vendorTokens(t, r)
			for _, want := range tc.wantTokens {
				if !vendorHasToken(tokens, want) {
					t.Errorf("missing token %q in %v", want, tokens)
				}
			}
			for _, unwanted := range tc.wantNoToken {
				if vendorHasToken(tokens, unwanted) {
					t.Errorf("unexpected token %q in %v", unwanted, tokens)
				}
			}
			if r.Score < 0 || r.Score > 100 {
				t.Errorf("score not bounded: %.1f", r.Score)
			}
			if len([]rune(r.Detail)) > vendorFraudMaxDetailRunes+1 {
				t.Errorf("detail is not bounded: %d runes", len([]rune(r.Detail)))
			}
		})
	}
}

func TestVendorFraudNilEmailAndDisabled(t *testing.T) {
	s := NewVendorFraud(nil)
	if r := s.Scan(context.Background(), nil); r.Verdict != "clean" {
		t.Fatalf("nil email verdict = %q, want clean", r.Verdict)
	}
	s.SetEnabled(false)
	if r := s.Scan(context.Background(), &pipeline.Email{TextBody: "our bank details have changed"}); r.Verdict != "skip" {
		t.Fatalf("disabled verdict = %q, want skip", r.Verdict)
	}
}

func TestVendorFraudFirstContactPayment(t *testing.T) {
	invoice := "Please find invoice 42 attached. Payment is due within 30 days."

	t.Run("without history", func(t *testing.T) {
		s := NewVendorFraud(newVendorFraudDB(t))
		email := vendorOrgEmail(1)
		email.FromAddress = "billing@new-vendor.example"
		email.FromDomain = "new-vendor.example"
		email.TextBody = invoice
		r := s.Scan(context.Background(), &email)
		if !vendorHasToken(vendorTokens(t, r), "vendor_first_contact_payment") {
			t.Fatalf("unknown vendor domain should be first contact: %+v", r)
		}
	})

	t.Run("with history", func(t *testing.T) {
		gdb := newVendorFraudDB(t)
		seedVendorScan(t, gdb, 1, "billing@known-vendor.example", "old@known-vendor.example")
		s := NewVendorFraud(gdb)
		email := vendorOrgEmail(1)
		email.FromAddress = "billing@known-vendor.example"
		email.FromDomain = "known-vendor.example"
		email.TextBody = invoice
		r := s.Scan(context.Background(), &email)
		if vendorHasToken(vendorTokens(t, r), "vendor_first_contact_payment") {
			t.Fatalf("known vendor domain must not be first contact: %+v", r)
		}
		if r.Verdict != "clean" {
			t.Fatalf("legitimate repeat vendor invoice verdict = %q, want clean", r.Verdict)
		}
	})

	t.Run("history is organization scoped", func(t *testing.T) {
		gdb := newVendorFraudDB(t)
		seedVendorScan(t, gdb, 2, "billing@known-vendor.example", "old@known-vendor.example")
		s := NewVendorFraud(gdb)
		email := vendorOrgEmail(1)
		email.FromAddress = "billing@known-vendor.example"
		email.FromDomain = "known-vendor.example"
		email.TextBody = invoice
		r := s.Scan(context.Background(), &email)
		if !vendorHasToken(vendorTokens(t, r), "vendor_first_contact_payment") {
			t.Fatalf("another organization's history must not suppress first contact: %+v", r)
		}
	})
}

func TestVendorFraudThreadDomainChange(t *testing.T) {
	gdb := newVendorFraudDB(t)
	seedVendorScan(t, gdb, 1, "billing@acme.com", "parent@acme.com")
	s := NewVendorFraud(gdb)

	email := vendorOrgEmail(1)
	email.FromAddress = "billing@acme-billing.com"
	email.FromDomain = "acme-billing.com"
	email.FromDisplayName = "Acme Corp"
	email.References = "<parent@acme.com>"
	email.TextBody = "Re: invoice 42. Payment is due. Our bank details have changed to the new IBAN DE00."

	r := s.Scan(context.Background(), &email)
	tokens := vendorTokens(t, r)
	if !vendorHasToken(tokens, "vendor_domain_mismatch") {
		t.Fatalf("lookalike domain in a known thread should be a mismatch: %v", tokens)
	}
	if !vendorHasToken(tokens, "vendor_display_name_spoof") {
		t.Fatalf("display name matching the prior vendor domain should be a spoof: %v", tokens)
	}
	if !vendorHasToken(tokens, "vendor_bank_change") {
		t.Fatalf("bank change wording missing: %v", tokens)
	}
}

func TestVendorFraudRelatedThreadDomainIgnoredForUnrelatedParticipant(t *testing.T) {
	gdb := newVendorFraudDB(t)
	seedVendorScan(t, gdb, 1, "alice@customer.example", "parent@customer.example")
	s := NewVendorFraud(gdb)

	email := vendorOrgEmail(1)
	email.FromAddress = "billing@acme.com"
	email.FromDomain = "acme.com"
	email.FromDisplayName = "Acme Billing"
	email.References = "<parent@customer.example>"
	email.TextBody = "Invoice 42 attached, payment due."

	r := s.Scan(context.Background(), &email)
	if vendorHasToken(vendorTokens(t, r), "vendor_domain_mismatch") {
		t.Fatalf("an unrelated thread participant is not a vendor domain change: %+v", r)
	}
}

func TestVendorFraudDegradesWithoutDatabase(t *testing.T) {
	s := NewVendorFraud(nil)

	// Body-only analysis still runs.
	email := pipeline.Email{
		FromAddress: "billing@vendor.example",
		TextBody:    "Our bank details have changed. New IBAN DE00.",
	}
	r := s.Scan(context.Background(), &email)
	if !vendorHasToken(vendorTokens(t, r), "vendor_bank_change") {
		t.Fatalf("body-only detection lost without a database: %+v", r)
	}

	// First contact is only reused from thread context when it was derived;
	// with no history and no thread field there is no history signal.
	email = pipeline.Email{
		FromAddress: "billing@vendor.example",
		TextBody:    "Invoice 42, payment due.",
	}
	r = s.Scan(context.Background(), &email)
	if vendorHasToken(vendorTokens(t, r), "vendor_first_contact_payment") {
		t.Fatalf("no database and no thread context must not assume first contact: %+v", r)
	}

	// The pipeline's existing thread field is reused when present.
	email.ThreadFirstContact = true
	r = s.Scan(context.Background(), &email)
	if !vendorHasToken(vendorTokens(t, r), "vendor_first_contact_payment") {
		t.Fatalf("thread first-contact context should be reused: %+v", r)
	}
}

func TestVendorFraudLargeBodyStaysBounded(t *testing.T) {
	// A multi-megabyte body is trimmed to the analysis budget, but the tail is
	// kept so payment instructions appended at the end are still detected.
	padding := strings.Repeat("quarterly report line without any indicators. ", (vendorFraudBodyBudget*2)/50)
	email := pipeline.Email{
		FromAddress: "billing@vendor.example",
		TextBody:    padding + "Our bank details have changed. New IBAN DE00.",
	}
	r := NewVendorFraud(nil).Scan(context.Background(), &email)
	if !vendorHasToken(vendorTokens(t, r), "vendor_bank_change") {
		t.Fatalf("tail of a large body should still be analyzed: %+v", r)
	}
	bounded := vendorFraudBoundedBody(email.TextBody)
	if len(bounded) > vendorFraudBodyBudget+vendorFraudTailBudget+1 {
		t.Fatalf("bounded body = %d bytes, budget %d", len(bounded), vendorFraudBodyBudget+vendorFraudTailBudget+1)
	}
}

func BenchmarkVendorFraud20MB(b *testing.B) {
	line := "Please review the quarterly report and contact the team if you have questions. "
	body := strings.Repeat(line, (20*1024*1024)/len(line))
	email := &pipeline.Email{FromAddress: "billing@vendor.example", TextBody: body}
	s := NewVendorFraud(nil)
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Scan(context.Background(), email)
	}
}
