package connectors

import "testing"

func TestMessageRefDedupKey(t *testing.T) {
	imap := MessageRef{Provider: ProviderIMAP, AccountName: "a", FolderID: "INBOX", ExternalID: "7", LegacyUID: 7}
	if got := imap.DedupKey(); got != "a:INBOX:7" {
		t.Fatalf("imap key = %q", got)
	}
	graph := MessageRef{Provider: ProviderMicrosoft365, ConnectorID: 2, MailboxID: 9, ExternalID: "opaque/id"}
	if got := graph.DedupKey(); got != "microsoft365:2:9:opaque/id" {
		t.Fatalf("graph key = %q", got)
	}
}

func TestMessageRefValidate(t *testing.T) {
	if err := (MessageRef{}).Validate(); err == nil {
		t.Fatal("expected empty ref rejection")
	}
	if err := (MessageRef{Provider: ProviderMicrosoft365, ConnectorID: 1, MailboxID: 2, ExternalID: "x"}).Validate(); err != nil {
		t.Fatal(err)
	}
}
