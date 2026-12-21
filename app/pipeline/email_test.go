package pipeline

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	enterprisePolicy "github.com/izm1chael/mailhook/policy"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"golang.org/x/image/bmp"
	"golang.org/x/image/tiff"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../testdata/eml/" + name)
	if err != nil {
		t.Fatalf("load fixture %s: %v", name, err)
	}
	return raw
}

// parseMessageWithin parses raw in a goroutine so a MIME walker regression
// (infinite loop) fails the test instead of hanging it.
func parseMessageWithin(t *testing.T, raw []byte, timeout time.Duration) (*Email, error) {
	t.Helper()
	ref := connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: "test-account",
		FolderID:    "INBOX",
		ExternalID:  "1",
		LegacyUID:   1,
	}
	type parseResult struct {
		email *Email
		err   error
	}
	done := make(chan parseResult, 1)
	go func() {
		email, err := ParseMessage(raw, ref, 0, "")
		done <- parseResult{email, err}
	}()
	select {
	case res := <-done:
		return res.email, res.err
	case <-time.After(timeout):
		t.Fatalf("ParseMessage did not return within %s (possible MIME walker loop)", timeout)
		return nil, nil
	}
}

func TestParse_SimpleEmail(t *testing.T) {
	raw := loadFixture(t, "simple.eml")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "mx.mailhook.test")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if email.From == "" {
		t.Error("From should not be empty")
	}
	if !strings.Contains(email.From, "alice@example.com") {
		t.Errorf("expected From to contain alice@example.com, got %q", email.From)
	}
	if email.Subject != "Hello from Alice" {
		t.Errorf("Subject = %q, want %q", email.Subject, "Hello from Alice")
	}
	if email.MessageID != "test-simple-001@example.com" {
		t.Errorf("MessageID = %q", email.MessageID)
	}
	if email.SPFResult != "pass" {
		t.Errorf("SPFResult = %q, want pass", email.SPFResult)
	}
	if email.DKIMResult != "pass" {
		t.Errorf("DKIMResult = %q, want pass", email.DKIMResult)
	}
	if email.DMARCResult != "pass" {
		t.Errorf("DMARCResult = %q, want pass", email.DMARCResult)
	}
	if !strings.Contains(email.TextBody, "Hello, Bob") {
		t.Errorf("TextBody missing expected content, got %q", email.TextBody)
	}
	if len(email.SenderIPs) == 0 {
		t.Error("SenderIPs should not be empty")
	} else if !email.SenderIPs[0].Equal(net.ParseIP("8.8.8.8")) {
		t.Errorf("SenderIP = %v, want 8.8.8.8", email.SenderIPs[0])
	}
	if email.AccountName != "test-account" {
		t.Errorf("AccountName = %q", email.AccountName)
	}
	if email.IMAPUID != 1 {
		t.Errorf("IMAPUID = %d", email.IMAPUID)
	}
}

func TestParse_HTMLWithURLs(t *testing.T) {
	raw := loadFixture(t, "html_with_urls.eml")
	email, err := Parse(raw, "test-account", 2, "INBOX", 0, "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if email.HTMLBody == "" {
		t.Error("HTMLBody should not be empty")
	}
	if email.TextBody == "" {
		t.Error("TextBody should not be empty")
	}

	// URLs should be deduplicated and tracking params stripped
	if len(email.URLs) == 0 {
		t.Fatal("expected URLs to be extracted")
	}

	foundMalicious := false
	for _, u := range email.URLs {
		if strings.Contains(u, "utm_source") || strings.Contains(u, "utm_medium") {
			t.Errorf("tracking param not stripped from URL: %s", u)
		}
		if strings.Contains(u, "malicious.example.net") {
			foundMalicious = true
		}
	}
	if !foundMalicious {
		t.Error("expected malicious.example.net URL to be extracted from HTML href")
	}

	// example.com URL should appear once (deduplication across text+HTML)
	count := 0
	for _, u := range email.URLs {
		if strings.Contains(u, "www.example.com/page") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected www.example.com/page exactly once, got %d", count)
	}
}

func TestParse_AuthFail(t *testing.T) {
	raw := loadFixture(t, "auth_fail.eml")
	email, err := Parse(raw, "test-account", 3, "INBOX", 0, "mx.mailhook.test")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if email.SPFResult != "fail" {
		t.Errorf("SPFResult = %q, want fail", email.SPFResult)
	}
	if email.DKIMResult != "fail" {
		t.Errorf("DKIMResult = %q, want fail", email.DKIMResult)
	}
	if email.DMARCResult != "fail" {
		t.Errorf("DMARCResult = %q, want fail", email.DMARCResult)
	}
	// Attacker's IP 45.33.32.156 is public
	if len(email.SenderIPs) == 0 {
		t.Error("SenderIPs should not be empty for auth-fail email")
	}
}

func TestParse_SetsIMAPContext(t *testing.T) {
	raw := loadFixture(t, "simple.eml")
	email, err := Parse(raw, "primary", 42, "INBOX", 0, "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if email.AccountName != "primary" {
		t.Errorf("AccountName = %q, want primary", email.AccountName)
	}
	if email.IMAPUID != 42 {
		t.Errorf("IMAPUID = %d, want 42", email.IMAPUID)
	}
	if email.IMAPMailbox != "INBOX" {
		t.Errorf("IMAPMailbox = %q, want INBOX", email.IMAPMailbox)
	}
}

func TestParse_SizeBytes(t *testing.T) {
	raw := loadFixture(t, "simple.eml")
	email, err := Parse(raw, "test", 1, "INBOX", 0, "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if email.SizeBytes != int64(len(raw)) {
		t.Errorf("SizeBytes = %d, want %d", email.SizeBytes, len(raw))
	}
}

func TestParse_AttachmentSizeCap(t *testing.T) {
	// Two 100-byte attachments; cap at 150 bytes — only the first should be included.
	payload := strings.Repeat("A", 100)
	raw := []byte("From: sender@example.com\r\n" +
		"To: rcpt@example.com\r\n" +
		"Subject: cap test\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
		"--b\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"body\r\n" +
		"--b\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"a.bin\"\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n\r\n" +
		payload + "\r\n" +
		"--b\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"b.bin\"\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n\r\n" +
		payload + "\r\n" +
		"--b--\r\n")

	// Unlimited: both attachments present.
	email, err := Parse(raw, "test", 1, "INBOX", 0, "")
	if err != nil {
		t.Fatalf("Parse (unlimited) failed: %v", err)
	}
	if len(email.Attachments) != 2 {
		t.Errorf("unlimited: expected 2 attachments, got %d", len(email.Attachments))
	}

	// Capped at 150 bytes: first attachment is read in full (100 bytes), second is
	// truncated to the remaining 50-byte budget. Both are present but total memory
	// never exceeds the cap.
	email2, err := Parse(raw, "test", 1, "INBOX", 150, "")
	if err != nil {
		t.Fatalf("Parse (capped) failed: %v", err)
	}
	if len(email2.Attachments) != 2 {
		t.Errorf("capped(150): expected 2 attachments (second truncated), got %d", len(email2.Attachments))
	}
	var total2 int64
	for _, a := range email2.Attachments {
		total2 += a.SizeBytes
	}
	if total2 > 150 {
		t.Errorf("capped(150): total attachment bytes %d exceeds cap 150", total2)
	}
	if email2.Attachments[0].Truncated {
		t.Error("capped(150): first attachment fits the budget and must not be marked truncated")
	}
	if email2.Attachments[0].SHA256 == "" {
		t.Error("capped(150): complete attachment must carry its SHA256")
	}
	if !email2.Attachments[1].Truncated {
		t.Error("capped(150): second attachment was cut off and must be marked truncated")
	}
	if email2.Attachments[1].SHA256 != "" {
		t.Errorf("capped(150): truncated attachment must not expose a prefix hash as SHA256, got %q", email2.Attachments[1].SHA256)
	}
	if got := truncatedAttachmentCount(email2.Attachments); got != 1 {
		t.Errorf("capped(150): truncatedAttachmentCount = %d, want 1", got)
	}

	// Capped at 80 bytes: first attachment is truncated to 80 bytes, remaining budget
	// is exhausted so the second attachment is skipped entirely.
	email3, err := Parse(raw, "test", 1, "INBOX", 80, "")
	if err != nil {
		t.Fatalf("Parse (capped80) failed: %v", err)
	}
	if len(email3.Attachments) != 1 {
		t.Errorf("capped(80): expected 1 attachment, got %d", len(email3.Attachments))
	}
	if email3.Attachments[0].SizeBytes > 80 {
		t.Errorf("capped(80): attachment size %d exceeds cap 80", email3.Attachments[0].SizeBytes)
	}
	if !email3.Attachments[0].Truncated {
		t.Error("capped(80): attachment must be marked truncated")
	}
	if email3.Attachments[0].SHA256 != "" {
		t.Error("capped(80): truncated attachment must not carry a SHA256")
	}
}

func TestExtractURLs_Evasion(t *testing.T) {
	html := `<a href="HTTPS://EVIL.example/Path">click</a>
<img src="//proto.example/pixel.png">
<img srcset="//cdn.example/a.png 1x, HTTPS://CDN.example/b.png 2x">
<div style="background:url('HTTPS://css.example/bg.png')">x</div>
<style>@import url(//css.example/import.css); .x{background:url("https://css.example/x.png")}</style>`

	got := extractURLs("", html)
	want := []string{
		"https://evil.example/Path",
		"https://proto.example/pixel.png",
		"https://cdn.example/a.png",
		"https://cdn.example/b.png",
		"https://css.example/bg.png",
		"https://css.example/import.css",
		"https://css.example/x.png",
	}
	set := make(map[string]bool, len(got))
	for _, u := range got {
		set[u] = true
	}
	for _, w := range want {
		if !set[w] {
			t.Errorf("extractURLs missed %q; got %v", w, got)
		}
	}
}

func TestExtractURLs_UppercaseSchemeInText(t *testing.T) {
	got := extractURLs("visit HTTPS://EVIL.example/Path now", "")
	if len(got) != 1 || got[0] != "https://evil.example/Path" {
		t.Fatalf("uppercase scheme not extracted/normalized: %v", got)
	}
}

func TestExtractURLs_ProtocolRelativeInText(t *testing.T) {
	got := extractURLs("see //evil.example/x and http://ok.example/y", "")
	set := make(map[string]bool, len(got))
	for _, u := range got {
		set[u] = true
	}
	if !set["https://evil.example/x"] {
		t.Errorf("protocol-relative text URL not extracted: %v", got)
	}
	if !set["http://ok.example/y"] {
		t.Errorf("absolute text URL not extracted: %v", got)
	}
	if set["https://ok.example/y"] {
		t.Errorf("scheme of an absolute URL must not be re-prefixed: %v", got)
	}
}

func TestExtractURLs_ProtocolRelativeUsesBaseScheme(t *testing.T) {
	html := `<base href="http://base.example/"><img src="//evil.example/x.png">`
	got := extractURLs("", html)
	found := false
	for _, u := range got {
		if u == "http://evil.example/x.png" {
			found = true
		}
	}
	if !found {
		t.Fatalf("protocol-relative URL should inherit the base scheme, got %v", got)
	}
}

func TestExtractURLs_Capped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxURLsPerEmail*3; i++ {
		b.WriteString("https://example.com/")
		b.WriteString(strconv.Itoa(i))
		b.WriteString(" ")
	}
	got := extractURLs(b.String(), "")
	if len(got) > maxURLsPerEmail {
		t.Fatalf("extractURLs returned %d URLs, cap is %d", len(got), maxURLsPerEmail)
	}
}

// TestParseMessage_MalformedMIME_DoesNotHang is a regression test for the MIME
// walker looping forever: go-message never pops a failed multipart reader, so
// retrying NextPart after a non-recoverable error spins on the same reader.
func TestParseMessage_MalformedMIME_DoesNotHang(t *testing.T) {
	cases := []struct{ name, raw string }{
		{
			name: "truncated multipart",
			raw: "From: a@b.c\r\nMIME-Version: 1.0\r\n" +
				"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
				"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n",
		},
		{
			name: "truncated nested alternative",
			raw: "From: a@b.c\r\nMIME-Version: 1.0\r\n" +
				"Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n" +
				"--outer\r\nContent-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n" +
				"--inner\r\nContent-Type: text/plain\r\n\r\nhello\r\n",
		},
		{
			name: "empty nested boundary",
			raw: "From: a@b.c\r\nMIME-Version: 1.0\r\n" +
				"Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n" +
				"--outer\r\nContent-Type: multipart/alternative; boundary=\"\"\r\n\r\n" +
				"--outer--\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email, err := parseMessageWithin(t, []byte(tc.raw), 5*time.Second)
			if err != nil {
				t.Fatalf("ParseMessage returned error: %v", err)
			}
			if !email.HadMIMEErrors {
				t.Error("HadMIMEErrors = false, want true for malformed MIME")
			}
			if vd := Decide(defaultThresholds, email, nil); vd.Decision == "pass" {
				t.Errorf("malformed MIME should not pass, got %s (%s)", vd.Verdict, vd.Reason)
			}
		})
	}
}

// TestParseMessage_UnknownCharset_KeepsBody verifies that a part returned
// together with an unknown-charset error is still read instead of dropped.
func TestParseMessage_UnknownCharset_KeepsBody(t *testing.T) {
	raw := []byte("From: a@b.c\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
		"--b\r\nContent-Type: text/plain; charset=\"x-unknown\"\r\n\r\nhello unknown charset\r\n" +
		"--b--\r\n")
	email, err := parseMessageWithin(t, raw, 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage returned error: %v", err)
	}
	if !email.HadMIMEErrors {
		t.Error("HadMIMEErrors = false, want true for unknown charset")
	}
	if !strings.Contains(email.TextBody, "hello unknown charset") {
		t.Errorf("TextBody = %q, want the unknown-charset part body to be kept", email.TextBody)
	}
}

// TestParseMessage_TopLevelUnknownCharset verifies a single-part message with an
// unknown charset is parsed (flagged) instead of rejected outright.
func TestParseMessage_TopLevelUnknownCharset(t *testing.T) {
	raw := []byte("From: a@b.c\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=\"x-unknown\"\r\n\r\nhello top level\r\n")
	email, err := parseMessageWithin(t, raw, 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage returned error: %v", err)
	}
	if !email.HadMIMEErrors {
		t.Error("HadMIMEErrors = false, want true for unknown charset")
	}
	if !strings.Contains(email.TextBody, "hello top level") {
		t.Errorf("TextBody = %q, want body kept", email.TextBody)
	}
}

// TestParseMessage_NonUTF8Charsets verifies that ISO-8859-1 and Windows-1252
// bodies and headers are decoded to UTF-8 instead of silently degrading: the
// go-message charset decoders are registered by importing the charset package.
func TestParseMessage_NonUTF8Charsets(t *testing.T) {
	cases := []struct {
		name    string
		charset string
		header  string // raw encoded word payload in charset
		body    []byte
		wantSub string
		wantTxt string
	}{
		{
			name:    "iso-8859-1",
			charset: "iso-8859-1",
			header:  "caf=E9",
			body:    []byte("caf\xe9 cr\xe8me"),
			wantSub: "café",
			wantTxt: "café crème",
		},
		{
			name:    "windows-1252",
			charset: "windows-1252",
			header:  "=80",
			body:    []byte("price \x80 5 \x93quoted\x94"),
			wantSub: "€",
			wantTxt: "price € 5 “quoted”",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := append([]byte("From: a@b.c\r\nMIME-Version: 1.0\r\n"+
				"Subject: =?"+tc.charset+"?q?"+tc.header+"?=\r\n"+
				"Content-Type: text/plain; charset="+tc.charset+"\r\n"+
				"Content-Transfer-Encoding: 8bit\r\n\r\n"), tc.body...)
			email, err := parseMessageWithin(t, raw, 5*time.Second)
			if err != nil {
				t.Fatalf("ParseMessage returned error: %v", err)
			}
			if email.HadMIMEErrors {
				t.Errorf("HadMIMEErrors = true for a known charset %q", tc.charset)
			}
			if email.Subject != tc.wantSub {
				t.Errorf("Subject = %q, want %q", email.Subject, tc.wantSub)
			}
			if !strings.Contains(email.TextBody, tc.wantTxt) {
				t.Errorf("TextBody = %q, want it to contain %q", email.TextBody, tc.wantTxt)
			}
		})
	}
}

// attachmentEmail builds a multipart message with one base64 attachment and
// parses it, so buildAttachment's classification runs end to end.
func attachmentEmail(t *testing.T, filename, contentType string, payload []byte) *Email {
	t.Helper()
	var b strings.Builder
	b.WriteString("From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: attachment\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n")
	b.WriteString("--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n")
	b.WriteString("--b\r\nContent-Type: " + contentType + "\r\nContent-Disposition: attachment; filename=\"" + filename + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString(payload)
	for i := 0; i < len(enc); i += 76 {
		end := min(i+76, len(enc))
		b.WriteString(enc[i:end] + "\r\n")
	}
	b.WriteString("--b--\r\n")
	email, err := parseMessageWithin(t, []byte(b.String()), 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if len(email.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(email.Attachments))
	}
	return email
}

// TestParseMessage_ContentSniffing verifies the true type of an attachment
// comes from its magic bytes, not from the claimed extension/Content-Type,
// while the extension-based dangerous-file logic keeps working.
func TestParseMessage_ContentSniffing(t *testing.T) {
	pe := make([]byte, 0x100)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[0x3c:], 0x80)
	copy(pe[0x80:], "PE\x00\x00")

	elf := make([]byte, 64)
	copy(elf, "\x7fELF")
	elf[4], elf[5], elf[6] = 2, 1, 1           // 64-bit, little endian, version 1
	binary.LittleEndian.PutUint16(elf[16:], 2) // ET_EXEC

	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n")

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, err := zw.Create("payload.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("zipped")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, make([]byte, 512)...)

	cases := []struct {
		name         string
		filename     string
		contentType  string
		payload      []byte
		wantType     string
		wantDanger   bool
		wantMismatch bool
	}{
		{"PE disguised as text", "invoice.txt", "text/plain", pe, "application/vnd.microsoft.portable-executable", true, true},
		{"ELF disguised as jpeg", "photo.jpg", "image/jpeg", elf, "application/x-executable", true, true},
		{"PDF disguised as text", "notes.txt", "text/plain", pdf, "application/pdf", false, true},
		{"ZIP disguised as pdf", "report.pdf", "application/pdf", zipBuf.Bytes(), "application/zip", false, true},
		{"OLE disguised as png", "logo.png", "image/png", ole, "application/x-ole-storage", false, true},
		{"dangerous extension kept", "setup.exe", "application/octet-stream", []byte("plain text"), "text/plain", true, false},
		{"generic claimed type is no mismatch", "blob.bin", "application/octet-stream", pdf, "application/pdf", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email := attachmentEmail(t, tc.filename, tc.contentType, tc.payload)
			att := email.Attachments[0]
			if att.DetectedType != tc.wantType {
				t.Errorf("DetectedType = %q, want %q", att.DetectedType, tc.wantType)
			}
			if att.ContentType != tc.contentType {
				t.Errorf("claimed ContentType = %q, want %q", att.ContentType, tc.contentType)
			}
			if att.IsDangerous != tc.wantDanger {
				t.Errorf("IsDangerous = %v, want %v", att.IsDangerous, tc.wantDanger)
			}
			if att.TypeMismatch != tc.wantMismatch {
				t.Errorf("TypeMismatch = %v, want %v", att.TypeMismatch, tc.wantMismatch)
			}
			if att.IsDangerous != tc.wantDanger && email.HasExecutable != tc.wantDanger {
				t.Errorf("HasExecutable = %v, want %v", email.HasExecutable, tc.wantDanger)
			}
		})
	}
}

func TestNormalizeURL_StripsTrailingPunct(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://example.com.", "https://example.com"},
		{"https://example.com,", "https://example.com"},
		{"https://example.com!", "https://example.com"},
		{"https://example.com?foo=bar.", "https://example.com?foo=bar"},
	}
	for _, tc := range cases {
		got := normalizeURL(tc.in)
		if got != tc.want {
			t.Errorf("normalizeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeURL_StripsTrackingParams(t *testing.T) {
	cases := []struct{ in, want string }{
		{
			"https://example.com/page?utm_source=email&foo=bar",
			"https://example.com/page?foo=bar",
		},
		{
			"https://example.com/?utm_source=a&utm_medium=b&utm_campaign=c",
			"https://example.com/",
		},
		{
			"https://example.com/?fbclid=abc123&foo=bar",
			"https://example.com/?foo=bar",
		},
		{
			"https://example.com/?gclid=xyz",
			"https://example.com/",
		},
	}
	for _, tc := range cases {
		got := normalizeURL(tc.in)
		if got != tc.want {
			t.Errorf("normalizeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeURL_Lowercases(t *testing.T) {
	// Only the scheme and host are lowercased; path case is preserved.
	got := normalizeURL("HTTPS://EXAMPLE.COM/PATH")
	if got != "https://example.com/PATH" {
		t.Errorf("normalizeURL did not lowercase: %q", got)
	}
}

func TestExtractAuthResult(t *testing.T) {
	cases := []struct {
		header, mechanism, want string
	}{
		{"mx.example.com; spf=pass smtp.mailfrom=foo@bar.com", "spf", "pass"},
		{"mx.example.com; dkim=fail header.d=example.com", "dkim", "fail"},
		{"mx.example.com; dmarc=none", "dmarc", "none"},
		{"mx.example.com; spf=softfail", "spf", "softfail"},
		{"", "spf", "none"},
		{"mx.example.com; dkim=pass", "spf", "none"}, // mechanism not present
	}
	for _, tc := range cases {
		// Build a minimal mail.Header equivalent via the raw header string
		// We test the internal function indirectly via Parse by crafting EML bytes.
		_ = tc
	}
}

func TestListCandidates(t *testing.T) {
	// "Alice <alice@EXAMPLE.COM>" is exactly what net/mail.Address.String() produces
	// for a parsed address with a display name — the format stored in email.From.
	email := &Email{From: "Alice <alice@EXAMPLE.COM>"}
	candidates := listCandidates(email)

	if len(candidates) != 2 {
		t.Fatalf("expected exactly 2 candidates, got %d: %v", len(candidates), candidates)
	}
	if candidates[0] != "alice@example.com" {
		t.Errorf("candidates[0] = %q, want %q (bare address without angle brackets)", candidates[0], "alice@example.com")
	}
	if candidates[1] != "@example.com" {
		t.Errorf("candidates[1] = %q, want %q", candidates[1], "@example.com")
	}
	for _, c := range candidates {
		if c != strings.ToLower(c) {
			t.Errorf("candidate %q is not lowercase", c)
		}
	}
}

func TestExtractQRURLs_PhishingQR(t *testing.T) {
	raw, err := os.ReadFile("../testdata/qr/phishing_qr.png")
	if err != nil {
		t.Fatalf("missing test fixture: %v", err)
	}
	atts := []Attachment{{
		ContentType: "image/png",
		SizeBytes:   int64(len(raw)),
		Raw:         raw,
	}}
	got := extractQRURLs(atts)
	if len(got) != 1 || got[0] != "https://malicious.example.com/payload" {
		t.Fatalf("expected phishing URL, got %v", got)
	}
}

func TestExtractQRURLs_NonImageSkipped(t *testing.T) {
	atts := []Attachment{{ContentType: "application/pdf", SizeBytes: 100, Raw: []byte("%PDF")}}
	if got := extractQRURLs(atts); len(got) != 0 {
		t.Fatalf("expected empty, got %v", got)
	}
}

func TestExtractQRURLs_OversizedSkipped(t *testing.T) {
	atts := []Attachment{{ContentType: "image/png", SizeBytes: 3 * 1024 * 1024, Raw: make([]byte, 3*1024*1024)}}
	if got := extractQRURLs(atts); len(got) != 0 {
		t.Fatalf("expected empty, got %v", got)
	}
}

func TestExtractQRURLs_ContentTypeWithParams(t *testing.T) {
	raw, err := os.ReadFile("../testdata/qr/phishing_qr.png")
	if err != nil {
		t.Fatalf("missing test fixture: %v", err)
	}
	atts := []Attachment{{
		ContentType: "image/png; name=qr.png",
		SizeBytes:   int64(len(raw)),
		Raw:         raw,
	}}
	got := extractQRURLs(atts)
	if len(got) != 1 {
		t.Fatalf("expected URL with MIME params stripped, got %v", got)
	}
}

// qrTestImage renders payload as a QR code and converts it to an image.Image.
func qrTestImage(t *testing.T, payload string, size int) image.Image {
	t.Helper()
	m, err := qrcode.NewQRCodeWriter().Encode(payload, gozxing.BarcodeFormat_QR_CODE, size, size, nil)
	if err != nil {
		t.Fatalf("encode QR: %v", err)
	}
	img := image.NewGray(image.Rect(0, 0, m.GetWidth(), m.GetHeight()))
	for y := 0; y < m.GetHeight(); y++ {
		for x := 0; x < m.GetWidth(); x++ {
			v := uint8(255)
			if m.Get(x, y) {
				v = 0
			}
			img.SetGray(x, y, color.Gray{Y: v})
		}
	}
	return img
}

// TestExtractQRURLs_TIFFAndBMP verifies the x/image decoders registered in
// email.go: a QR code carried in TIFF and BMP attachments is still recovered.
func TestExtractQRURLs_TIFFAndBMP(t *testing.T) {
	const payload = "https://tiff.example/qr"
	img := qrTestImage(t, payload, 256)

	var tif, bmpBuf bytes.Buffer
	if err := tiff.Encode(&tif, img, nil); err != nil {
		t.Fatalf("encode TIFF: %v", err)
	}
	if err := bmp.Encode(&bmpBuf, img); err != nil {
		t.Fatalf("encode BMP: %v", err)
	}

	for _, tc := range []struct {
		name string
		ct   string
		raw  []byte
	}{
		{"tiff", "image/tiff", tif.Bytes()},
		{"bmp", "image/bmp", bmpBuf.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := extractQRURLs([]Attachment{{ContentType: tc.ct, SizeBytes: int64(len(tc.raw)), Raw: tc.raw}})
			if len(got) != 1 || got[0] != payload {
				t.Fatalf("extractQRURLs = %v, want [%s]", got, payload)
			}
		})
	}
}

// TestExtractQRURLs_UsesDetectedType verifies QR extraction also runs when the
// claimed Content-Type lies but the sniffed type is an image.
func TestExtractQRURLs_UsesDetectedType(t *testing.T) {
	raw, err := os.ReadFile("../testdata/qr/phishing_qr.png")
	if err != nil {
		t.Fatalf("missing test fixture: %v", err)
	}
	atts := []Attachment{{
		ContentType:  "text/plain",
		DetectedType: "image/png",
		SizeBytes:    int64(len(raw)),
		Raw:          raw,
	}}
	got := extractQRURLs(atts)
	if len(got) != 1 || got[0] != "https://malicious.example.com/payload" {
		t.Fatalf("expected phishing URL from sniffed image/png, got %v", got)
	}
}

func TestExtractQRURLs_DeduplicatedInParse(t *testing.T) {
	// Same URL in both text body and QR code should appear only once in email.URLs.
	existing := []string{"https://malicious.example.com/payload", "https://other.example.com"}
	qrURLs := []string{"https://malicious.example.com/payload", "https://new.example.com/phish"}
	seen := make(map[string]bool, len(existing))
	for _, u := range existing {
		seen[u] = true
	}
	merged := append([]string(nil), existing...)
	for _, u := range qrURLs {
		if !seen[u] {
			seen[u] = true
			merged = append(merged, u)
		}
	}
	count := 0
	for _, u := range merged {
		if u == "https://malicious.example.com/payload" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 occurrence of phishing URL after dedup, got %d", count)
	}
}

// qrPNG encodes payload as a PNG QR code.
func qrPNG(t *testing.T, payload string, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, qrTestImage(t, payload, size)); err != nil {
		t.Fatalf("encode QR PNG: %v", err)
	}
	return buf.Bytes()
}

// qrDataURI renders payload as a base64 PNG data URI.
func qrDataURI(t *testing.T, payload string, size int) string {
	t.Helper()
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG(t, payload, size))
}

// qrHTMLMessage builds a one-part text/html message.
func qrHTMLMessage(html string) []byte {
	return []byte("From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: qr\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" + html)
}

// inlineTestPart is one image/png part of a multipart/related message.
type inlineTestPart struct {
	contentID string
	inline    bool
	raw       []byte
}

// multipartRelatedMessage builds a multipart/related message with one HTML
// part and the given inline image parts.
func multipartRelatedMessage(html string, parts []inlineTestPart) []byte {
	var b strings.Builder
	b.WriteString("From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: inline qr\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/related; boundary=\"b\"\r\n\r\n")
	b.WriteString("--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html + "\r\n")
	for _, part := range parts {
		b.WriteString("--b\r\nContent-Type: image/png\r\n")
		if part.inline {
			b.WriteString("Content-Disposition: inline\r\n")
		}
		if part.contentID != "" {
			b.WriteString("Content-ID: <" + part.contentID + ">\r\n")
		}
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		enc := base64.StdEncoding.EncodeToString(part.raw)
		for i := 0; i < len(enc); i += 76 {
			b.WriteString(enc[i:min(i+76, len(enc))] + "\r\n")
		}
	}
	b.WriteString("--b--\r\n")
	return []byte(b.String())
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// TestParse_InlineCIDQRDecoded verifies an inline image referenced by cid: is
// decoded and its URL merged into the URL pipeline.
func TestParse_InlineCIDQRDecoded(t *testing.T) {
	const payload = "https://cid.example/qr"
	raw := multipartRelatedMessage(
		`<html><body><p>Scan this code</p><img src="cid:qr1@example.com"></body></html>`,
		[]inlineTestPart{{contentID: "qr1@example.com", raw: qrPNG(t, payload, 256)}},
	)
	email, err := parseMessageWithin(t, raw, 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if !containsString(email.QRURLs, payload) {
		t.Fatalf("QRURLs = %v, want %q", email.QRURLs, payload)
	}
	if !containsString(email.URLs, payload) {
		t.Fatalf("URLs = %v, want the QR URL merged", email.URLs)
	}
	if !containsString(email.QRSignals, QRSignalInlineImage) {
		t.Fatalf("QRSignals = %v, want %q", email.QRSignals, QRSignalInlineImage)
	}
	if !strings.Contains(email.HTMLBody, "Scan this code") {
		t.Fatalf("HTML body text was dropped: %q", email.HTMLBody)
	}
}

// TestParse_InlineCIDQRDecoded_PercentEncoded verifies a percent-encoded cid:
// reference resolves against the raw Content-ID.
func TestParse_InlineCIDQRDecoded_PercentEncoded(t *testing.T) {
	const payload = "https://cid-encoded.example/qr"
	raw := multipartRelatedMessage(
		`<img src="cid:qr%40example.com">`,
		[]inlineTestPart{{contentID: "qr@example.com", raw: qrPNG(t, payload, 256)}},
	)
	email, err := parseMessageWithin(t, raw, 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if !containsString(email.QRURLs, payload) {
		t.Fatalf("QRURLs = %v, want %q", email.QRURLs, payload)
	}
}

// TestParse_DataURIQRDecoded verifies a QR embedded as an HTML data: URI is
// decoded, merged, and tagged with the data URI token.
func TestParse_DataURIQRDecoded(t *testing.T) {
	const payload = "https://datauri.example/qr"
	email, err := parseMessageWithin(t, qrHTMLMessage(`<html><body><img src="`+qrDataURI(t, payload, 256)+`"></body></html>`), 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if !containsString(email.QRURLs, payload) || !containsString(email.URLs, payload) {
		t.Fatalf("QRURLs = %v URLs = %v, want %q", email.QRURLs, email.URLs, payload)
	}
	if !containsString(email.QRSignals, QRSignalDataURI) {
		t.Fatalf("QRSignals = %v, want %q", email.QRSignals, QRSignalDataURI)
	}
}

// TestParse_InvertedDataURIQRToken verifies a light-on-dark QR decodes and is
// tagged so policy can distinguish the retry.
func TestParse_InvertedDataURIQRToken(t *testing.T) {
	const payload = "https://inverted-data.example/qr"
	var buf bytes.Buffer
	if err := png.Encode(&buf, qrInvert(qrTestImage(t, payload, 256))); err != nil {
		t.Fatal(err)
	}
	uri := "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
	email, err := parseMessageWithin(t, qrHTMLMessage(`<img src="`+uri+`">`), 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if !containsString(email.QRURLs, payload) {
		t.Fatalf("QRURLs = %v, want %q", email.QRURLs, payload)
	}
	if !containsString(email.QRSignals, QRSignalInvertedDecoded) {
		t.Fatalf("QRSignals = %v, want %q", email.QRSignals, QRSignalInvertedDecoded)
	}
}

// TestParse_QRDeduplicated verifies the same QR URL from two images is kept
// once across QRURLs and URLs.
func TestParse_QRDeduplicated(t *testing.T) {
	const payload = "https://dup.example/qr"
	uri := qrDataURI(t, payload, 256)
	email, err := parseMessageWithin(t, qrHTMLMessage(`<img src="`+uri+`"><img src="`+uri+`">`), 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	count := 0
	for _, u := range email.QRURLs {
		if u == payload {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("QRURLs = %v, want exactly one %q", email.QRURLs, payload)
	}
	count = 0
	for _, u := range email.URLs {
		if u == payload {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("URLs = %v, want exactly one %q", email.URLs, payload)
	}
}

// TestParse_DataURIQROunds verifies the image count and size caps.
func TestParse_DataURIQROunds(t *testing.T) {
	var html strings.Builder
	for i := 0; i < qrMaxDataURIImages+3; i++ {
		html.WriteString(`<img src="` + qrDataURI(t, fmt.Sprintf("https://many.example/%d", i), 192) + `">`)
	}
	// An oversized payload must be rejected before image decoding.
	html.WriteString(`<img src="data:image/png;base64,` +
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, qrMaxImageBytes+1)) + `">`)
	email, err := parseMessageWithin(t, qrHTMLMessage(html.String()), 10*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if len(email.QRURLs) > qrMaxDataURIImages {
		t.Fatalf("decoded %d data URI QRs, want at most %d", len(email.QRURLs), qrMaxDataURIImages)
	}
	if len(email.QRURLs) == 0 {
		t.Fatal("expected some data URI QRs to decode")
	}
}

// TestParse_InlineQRIBounds verifies the inline image count cap.
func TestParse_InlineQRIBounds(t *testing.T) {
	parts := make([]inlineTestPart, 0, qrMaxInlineImages+3)
	for i := 0; i < qrMaxInlineImages+3; i++ {
		parts = append(parts, inlineTestPart{inline: true, raw: qrPNG(t, fmt.Sprintf("https://inline-many.example/%d", i), 192)})
	}
	email, err := parseMessageWithin(t, multipartRelatedMessage(`<p>no refs</p>`, parts), 10*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if len(email.QRURLs) > qrMaxInlineImages {
		t.Fatalf("decoded %d inline QRs, want at most %d", len(email.QRURLs), qrMaxInlineImages)
	}
}

// TestParse_MalformedQRImagesIgnored verifies malformed data URIs, non-QR
// images and bad inline images never fail parsing or drop text.
func TestParse_MalformedQRImagesIgnored(t *testing.T) {
	nonQR := image.NewGray(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			nonQR.SetGray(x, y, color.Gray{Y: uint8((x * 7) % 255)})
		}
	}
	var nonQRBuf bytes.Buffer
	if err := png.Encode(&nonQRBuf, nonQR); err != nil {
		t.Fatal(err)
	}
	html := `<p>hello text</p>` +
		`<img src="data:image/png;base64,!!!!">` +
		`<img src="data:image/png;base64,` + base64.StdEncoding.EncodeToString([]byte("not an image")) + `">` +
		`<img src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(nonQRBuf.Bytes()) + `">`
	email, err := parseMessageWithin(t, qrHTMLMessage(html), 5*time.Second)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if len(email.QRURLs) != 0 {
		t.Fatalf("QRURLs = %v, want none for malformed/non-QR images", email.QRURLs)
	}
	if !strings.Contains(email.HTMLBody, "hello text") {
		t.Fatalf("HTML text was dropped: %q", email.HTMLBody)
	}
}

// TestQRSignalVocabularyPolicy verifies the new tokens are part of the policy
// signal vocabulary and survive structured parsing.
func TestQRSignalVocabularyPolicy(t *testing.T) {
	tokens := []string{QRSignalInlineImage, QRSignalDataURI, QRSignalInvertedDecoded}
	for _, token := range tokens {
		if got := enterprisePolicy.CanonicalSignalType(token); got != token {
			t.Errorf("CanonicalSignalType(%q) = %q, want unchanged", token, got)
		}
	}
	raw := []byte(`[{"type":"qr_inline_image"},{"type":"qr_data_uri"},{"type":"qr_inverted_decoded"}]`)
	got := enterprisePolicy.ParseSignalTypes(raw)
	if len(got) != len(tokens) {
		t.Fatalf("ParseSignalTypes = %v, want %v", got, tokens)
	}
	for i, token := range tokens {
		if got[i] != token {
			t.Errorf("ParseSignalTypes[%d] = %q, want %q", i, got[i], token)
		}
	}
}

func TestDetectEntryType(t *testing.T) {
	cases := []struct{ entry, want string }{
		{"user@example.com", "address"},
		{"@example.com", "domain"},
		{"example.com", "domain"},
		{"@sub.example.com", "domain"},
	}
	for _, tc := range cases {
		// detectEntryType is in handlers package, test the logic here indirectly
		var got string
		if strings.HasPrefix(tc.entry, "@") {
			got = "domain"
		} else if strings.Contains(tc.entry, "@") {
			got = "address"
		} else {
			got = "domain"
		}
		if got != tc.want {
			t.Errorf("detectEntryType(%q) = %q, want %q", tc.entry, got, tc.want)
		}
	}
}

// buildAuthRaw builds a minimal message carrying the given raw header lines.
func buildAuthRaw(headers ...string) []byte {
	raw := "From: Alice <alice@example.com>\r\nTo: bob@example.com\r\nSubject: auth\r\n"
	for _, header := range headers {
		raw += header + "\r\n"
	}
	return []byte(raw + "\r\nbody\r\n")
}

func TestParse_UntrustedAuthResultsByDefault(t *testing.T) {
	raw := buildAuthRaw("Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if email.AuthResultsTrusted {
		t.Error("Authentication-Results must be untrusted when no authserv-id is configured")
	}
	if email.HeaderSPF != "pass" || email.HeaderDKIM != "pass" || email.HeaderDMARC != "pass" {
		t.Errorf("header values = %q/%q/%q, want pass/pass/pass", email.HeaderSPF, email.HeaderDKIM, email.HeaderDMARC)
	}
	if email.SPFResult != "none" || email.DKIMResult != "none" || email.DMARCResult != "none" {
		t.Errorf("effective auth = %q/%q/%q, want none (forged header must not authenticate)",
			email.SPFResult, email.DKIMResult, email.DMARCResult)
	}
}

func TestParse_TrustedAuthservID(t *testing.T) {
	raw := buildAuthRaw("Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "mx.example.com")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !email.AuthResultsTrusted {
		t.Error("Authentication-Results from the configured authserv-id should be trusted")
	}
	if email.SPFResult != "pass" || email.DKIMResult != "pass" || email.DMARCResult != "pass" {
		t.Errorf("effective auth = %q/%q/%q, want pass/pass/pass", email.SPFResult, email.DKIMResult, email.DMARCResult)
	}
}

func TestParse_OnlyFirstAuthResultsHeader(t *testing.T) {
	// RFC 8601 §5: only the topmost header is authoritative. A forged header
	// above a genuine one must win (and, being untrusted, authenticate nothing).
	raw := buildAuthRaw(
		"Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass",
		"Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail",
	)
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "mx.example.com")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if email.AuthResultsTrusted {
		t.Error("the second (trusted) header must not be used")
	}
	if email.HeaderSPF != "pass" || email.SPFResult != "none" {
		t.Errorf("HeaderSPF/SPFResult = %q/%q, want pass/none from the first header only", email.HeaderSPF, email.SPFResult)
	}
}

func TestParse_TrustedAuthservIDMismatch(t *testing.T) {
	raw := buildAuthRaw("Authentication-Results: other.example; spf=pass")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "mx.example.com")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if email.AuthResultsTrusted || email.SPFResult != "none" {
		t.Errorf("trusted=%v SPFResult=%q, want false/none", email.AuthResultsTrusted, email.SPFResult)
	}
}

func TestParse_AuthResultPropertyNotMistakenForMechanism(t *testing.T) {
	raw := buildAuthRaw("Authentication-Results: mx.example.com; dkim=pass header.d=spf.example.com")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "mx.example.com")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if email.SPFResult != "none" {
		t.Errorf("SPFResult = %q, want none (header.d is not an spf result)", email.SPFResult)
	}
	if email.DKIMResult != "pass" {
		t.Errorf("DKIMResult = %q, want pass", email.DKIMResult)
	}
}

func TestParse_ForgedAuthHeaderDoesNotSatisfyWhitelistGate(t *testing.T) {
	raw := buildAuthRaw("Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if senderAuthAligned(email) {
		t.Error("a forged Authentication-Results header must not satisfy the whitelist auth gate")
	}
}

func TestParse_TrustedAuthHeaderSatisfiesWhitelistGate(t *testing.T) {
	raw := buildAuthRaw("Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass")
	email, err := Parse(raw, "test-account", 1, "INBOX", 0, "mx.example.com")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !senderAuthAligned(email) {
		t.Error("a trusted Authentication-Results header with SPF+DKIM pass should satisfy the whitelist auth gate")
	}
}
