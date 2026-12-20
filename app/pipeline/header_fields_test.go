package pipeline

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
)

func headerTestRef() connectors.MessageRef {
	return connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: "test-account",
		FolderID:    "INBOX",
		ExternalID:  "1",
		LegacyUID:   1,
	}
}

func parseHeaderEmail(t *testing.T, raw string) *Email {
	t.Helper()
	email, err := ParseMessage([]byte(raw), headerTestRef(), 0, "")
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	return email
}

func TestParseMessageTransitHeaderFields(t *testing.T) {
	raw := "Return-Path: <bounce@example.com>\r\n" +
		"From: Alice <alice@example.com>\r\n" +
		"Message-ID: <abc@mail.example.com>\r\n" +
		"Date: Mon, 2 Jan 2023 12:00:02 +0000\r\n" +
		"Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.com\r\n" +
		"Authentication-Results: Forged.Example.Net; dkim=pass header.d=example.com\r\n" +
		"Received: from mx2.relay.test (mx2.relay.test [8.8.8.8])\r\n" +
		"\tby inbox.test with ESMTP id abc;\r\n" +
		"\tMon, 2 Jan 2023 12:00:01 +0000\r\n" +
		"Received: from mx1.relay.test (mx1.relay.test [192.168.1.5])\r\n" +
		"\tby mx2.relay.test;\r\n" +
		"\tMon, 2 Jan 2023 11:00:00 +0000\r\n" +
		"Subject: test\r\n" +
		"To: bob@example.com\r\n" +
		"\r\n" +
		"body\r\n"

	email := parseHeaderEmail(t, raw)

	if email.ReturnPath != "<bounce@example.com>" {
		t.Errorf("ReturnPath = %q", email.ReturnPath)
	}
	if len(email.Received) != 2 {
		t.Fatalf("Received hops = %d, want 2", len(email.Received))
	}
	first := email.Received[0]
	if first.From != "mx2.relay.test" || first.By != "inbox.test" {
		t.Errorf("newest hop from/by = %q/%q", first.From, first.By)
	}
	if len(first.IPs) == 0 || !first.IPs[0].Equal(net.ParseIP("8.8.8.8")) {
		t.Errorf("newest hop IPs = %v, want 8.8.8.8", first.IPs)
	}
	wantDate := time.Date(2023, 1, 2, 12, 0, 1, 0, time.UTC)
	if !first.Date.Equal(wantDate) {
		t.Errorf("newest hop date = %v, want %v", first.Date, wantDate)
	}
	if len(email.Received[1].IPs) == 0 || !email.Received[1].IPs[0].Equal(net.ParseIP("192.168.1.5")) {
		t.Errorf("oldest hop IPs = %v, want 192.168.1.5", email.Received[1].IPs)
	}
	if len(email.AuthServIDs) != 2 || email.AuthServIDs[0] != "mx.example.com" || email.AuthServIDs[1] != "forged.example.net" {
		t.Errorf("AuthServIDs = %v, want [mx.example.com forged.example.net]", email.AuthServIDs)
	}
	if len(email.SenderIPs) == 0 || !email.SenderIPs[0].Equal(net.ParseIP("8.8.8.8")) {
		t.Errorf("SenderIPs = %v, want 8.8.8.8", email.SenderIPs)
	}
}

func TestParseMessageTransitHeadersAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: alice@example.com\r\n")
	// A single hostile Received value far beyond the field cap.
	b.WriteString("Received: from huge.test [" + strings.Repeat("x", 10000) + "]\r\n")
	// Twenty-nine more hops must be dropped after the cap.
	for i := 0; i < 29; i++ {
		b.WriteString("Received: from hop.test [1.1.1.1]; Mon, 2 Jan 2023 11:00:00 +0000\r\n")
	}
	b.WriteString("\r\nbody\r\n")

	email := parseHeaderEmail(t, b.String())

	if len(email.Received) != maxReceivedHeaders {
		t.Fatalf("Received hops = %d, want cap %d", len(email.Received), maxReceivedHeaders)
	}
	for i, hop := range email.Received {
		if len(hop.Raw) > maxHeaderFieldBytes {
			t.Fatalf("hop %d raw length = %d, want <= %d", i, len(hop.Raw), maxHeaderFieldBytes)
		}
	}
	if !email.Received[0].Date.IsZero() {
		t.Errorf("hop without a date got %v, want zero", email.Received[0].Date)
	}
}

func TestParseReceivedHopGarbage(t *testing.T) {
	for _, raw := range []string{
		"",
		"garbage",
		"\x00\x01\x02",
		"from",
		"from ",
		"by (foo) [not-an-ip]",
		"from \u0430\u0431\u0432 by \u65E5\u672C; not a date",
		"from \u0130STANBUL by \u0130; Mon, 2 Jan 2023 11:00:00 +0000",
		"from [::1] by [2001:db8::1]; Mon, 2 Jan 2023 11:00:00 +0000",
		strings.Repeat("a:", 500),
	} {
		hop := parseReceivedHop(raw)
		if len(hop.Raw) > maxHeaderFieldBytes {
			t.Errorf("raw not bounded: %d", len(hop.Raw))
		}
		if len(hop.IPs) > maxReceivedIPs {
			t.Errorf("too many IPs for %q: %d", raw, len(hop.IPs))
		}
	}
	hop := parseReceivedHop("from [::1] by [2001:db8::1]; Mon, 2 Jan 2023 11:00:00 +0000")
	if len(hop.IPs) != 2 || !hop.Date.Equal(time.Date(2023, 1, 2, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("parsed hop = %+v", hop)
	}
}

func FuzzParseReceivedHop(f *testing.F) {
	f.Add("from mail.example.com (mail.example.com [8.8.8.8]) by mx.test; Mon, 2 Jan 2023 11:00:00 +0000")
	f.Add("from \u0130STANBUL by \u0130; not a date")
	f.Add("[::1]")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		hop := parseReceivedHop(raw)
		if len(hop.IPs) > maxReceivedIPs {
			t.Fatalf("IPs not bounded: %d", len(hop.IPs))
		}
		if len(hop.Raw) > maxHeaderFieldBytes {
			t.Fatalf("raw not bounded: %d", len(hop.Raw))
		}
	})
}
