package siem

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWebhookSendsJSONLineWithSignature(t *testing.T) {
	type captured struct {
		body   []byte
		header http.Header
	}
	got := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- captured{body: body, header: r.Header.Clone()}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sink := newWebhookSink(Config{WebhookURL: srv.URL, WebhookSecret: "topsecret", RequestTimeout: time.Second})
	ev := Event{Kind: KindVerdict, Time: time.Now().UTC(), Verdict: "PHISH", Subject: "invoice"}
	if err := sink.Send(context.Background(), ev); err != nil {
		t.Fatalf("send: %v", err)
	}
	req := <-got
	if !strings.HasSuffix(string(req.body), "\n") {
		t.Errorf("body is not JSON lines: %q", req.body)
	}
	var decoded Event
	if err := json.Unmarshal(req.body, &decoded); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if decoded.Subject != "invoice" || decoded.Verdict != "PHISH" {
		t.Errorf("decoded = %+v", decoded)
	}

	ts := req.header.Get("X-MailHook-Timestamp")
	if ts == "" {
		t.Fatal("missing timestamp header")
	}
	if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		t.Fatalf("timestamp %q is not unix seconds", ts)
	}
	legacyMAC := hmac.New(sha256.New, []byte("topsecret"))
	legacyMAC.Write(req.body)
	if want := "sha256=" + hex.EncodeToString(legacyMAC.Sum(nil)); req.header.Get("X-MailHook-Signature") != want {
		t.Errorf("legacy signature = %q, want %q", req.header.Get("X-MailHook-Signature"), want)
	}
	tsMAC := hmac.New(sha256.New, []byte("topsecret"))
	tsMAC.Write([]byte(ts))
	tsMAC.Write([]byte("."))
	tsMAC.Write(req.body)
	if want := "sha256=" + hex.EncodeToString(tsMAC.Sum(nil)); req.header.Get("X-MailHook-Signature-V2") != want {
		t.Errorf("timestamped signature = %q, want %q", req.header.Get("X-MailHook-Signature-V2"), want)
	}
}

func TestWebhookRetriesAndReportsStatus(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "try again", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := newWebhookSink(Config{WebhookURL: srv.URL, RequestTimeout: time.Second})
	e := newWithSinks(Config{
		Enabled: true, Events: []string{"verdict"},
		MaxRetries: 2, RetryBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
	}, testLogger(), sink)
	runExporter(t, e)
	e.Emit(Event{Kind: KindVerdict, Verdict: "PHISH"})
	waitFor(t, "webhook retry", func() bool { return e.Stats().Delivered == 1 })
	if calls != 2 {
		t.Errorf("webhook calls = %d, want 2", calls)
	}
}

func TestSyslogTCPMessageFormat(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	lines := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		lines <- line
	}()

	sink := newSyslogSink(Config{SyslogAddr: ln.Addr().String(), SyslogNetwork: "tcp", SyslogFacility: 13, RequestTimeout: time.Second}, false)
	ev := Event{Kind: KindVerdict, Time: time.Date(2026, 12, 20, 10, 30, 0, 0, time.UTC), Severity: SeverityHigh, Verdict: "PHISH", Subject: "invoice"}
	if err := sink.Send(context.Background(), ev); err != nil {
		t.Fatalf("send: %v", err)
	}
	line := strings.TrimSpace(<-lines)

	// <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
	if !strings.HasPrefix(line, "<") {
		t.Fatalf("missing PRI: %q", line)
	}
	priEnd := strings.Index(line, ">")
	pri, err := strconv.Atoi(line[1:priEnd])
	if err != nil {
		t.Fatalf("bad PRI: %v", err)
	}
	if want := 13*8 + 3; pri != want { // log audit facility, error severity for high
		t.Errorf("PRI = %d, want %d", pri, want)
	}
	rest := line[priEnd+1:]
	fields := strings.SplitN(rest, " ", 6)
	if len(fields) < 6 {
		t.Fatalf("header too short: %q", rest)
	}
	if fields[0] != "1" {
		t.Errorf("version = %q, want 1", fields[0])
	}
	if fields[1] != "2026-12-20T10:30:00.000Z" {
		t.Errorf("timestamp = %q", fields[1])
	}
	if fields[3] != "mailhook" || fields[4] != "-" {
		t.Errorf("app/procid = %q/%q, want mailhook/-", fields[3], fields[4])
	}
	if fields[5] != "VERDICT-PHISH - " && !strings.HasPrefix(fields[5], "VERDICT-PHISH - ") {
		t.Errorf("msgid/structured data = %q", fields[5])
	}
	msg := strings.TrimPrefix(fields[5], "VERDICT-PHISH - ")
	var decoded Event
	if err := json.Unmarshal([]byte(msg), &decoded); err != nil {
		t.Fatalf("MSG is not JSON: %v (%q)", err, msg)
	}
	if decoded.Subject != "invoice" || decoded.Verdict != "PHISH" {
		t.Errorf("decoded = %+v", decoded)
	}
}

func TestSyslogSeverityMapping(t *testing.T) {
	cases := map[string]int{
		SeverityCritical: 2, SeverityHigh: 3, SeverityMedium: 4,
		SeverityLow: 5, SeverityInfo: 6, "": 5,
	}
	for severity, want := range cases {
		if got := syslogSeverity(severity); got != want {
			t.Errorf("syslogSeverity(%q) = %d, want %d", severity, got, want)
		}
	}
}

func TestFormatCEFAndEscaping(t *testing.T) {
	ev := Event{
		Kind: KindVerdict, Time: time.Date(2026, 12, 20, 10, 30, 0, 0, time.UTC),
		Severity: SeverityCritical, Verdict: "MALWARE", ScanID: 7, OrganizationID: 2,
		Subject: "bad|subject=with\\chars\nnewline", From: "alice@example.com",
		Reason: "detected = true",
	}
	line := FormatCEF(ev)
	if !strings.HasPrefix(line, "CEF:0|MailHook|MailHook|1.0|verdict.MALWARE|MailHook verdict MALWARE|10|") {
		t.Fatalf("CEF header = %q", line)
	}
	if strings.Contains(strings.SplitN(line, "|", 8)[7], "\n") {
		t.Error("extension contains a raw newline")
	}
	for _, want := range []string{
		`cs2Label=Subject`,
		`cs2=bad|subject\=with\\chars\nnewline`,
		`cs1=alice@example.com`,
		`msg=detected \= true`,
		`externalId=7`,
		`cn1=2`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("CEF line is missing %q: %s", want, line)
		}
	}
}

func TestFormatCEFHeaderEscaping(t *testing.T) {
	ev := Event{Kind: KindAction, Action: "RELEASE|DELETE", Severity: SeverityLow}
	line := FormatCEF(ev)
	if !strings.HasPrefix(line, `CEF:0|MailHook|MailHook|1.0|action.RELEASE\|DELETE|`) {
		t.Errorf("signature header was not escaped: %q", line)
	}
}

func TestCEFSeverityMapping(t *testing.T) {
	cases := map[string]int{SeverityCritical: 10, SeverityHigh: 8, SeverityMedium: 5, SeverityLow: 2, SeverityInfo: 1, "": 3}
	for severity, want := range cases {
		if got := cefSeverity(severity); got != want {
			t.Errorf("cefSeverity(%q) = %d, want %d", severity, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	ev := Redact(Event{From: "alice@example.com", Subject: "secret", To: "bob@example.com", MessageID: "<m@x>"})
	if ev.From != "***@example.com" {
		t.Errorf("from = %q", ev.From)
	}
	if ev.Subject != "[redacted]" {
		t.Errorf("subject = %q", ev.Subject)
	}
	if ev.To != "bob@example.com" || ev.MessageID != "<m@x>" {
		t.Errorf("operational metadata was changed: %+v", ev)
	}
	for input, want := range map[string]string{"": "", "alice@example.com": "***@example.com", "no-at": "***"} {
		if got := maskAddress(input); got != want {
			t.Errorf("maskAddress(%q) = %q, want %q", input, got, want)
		}
	}
}
