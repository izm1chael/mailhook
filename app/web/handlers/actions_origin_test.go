package handlers

import (
	"io"
	"log/slog"
	"testing"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
)

// TestUpdateStatusWithRefPreservesOrigin verifies a release/quarantine status
// update rewrites the current location but never the immutable origin identity.
func TestUpdateStatusWithRefPreservesOrigin(t *testing.T) {
	gdb := newTestDB(t)
	h := NewActionsHandler(gdb, newTestStore(t), NewAccountRegistry(), nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	scan := createScan(t, gdb, &db.Scan{
		AccountName:       "acct",
		AccountUID:        "acct:Quarantine:1",
		IMAPMailbox:       "Quarantine",
		IMAPUID:           1,
		Provider:          connectors.ProviderIMAP,
		ProviderFolderID:  "Quarantine",
		ProviderMessageID: "1",
		Status:            db.StatusQuarantined,
	})
	// createScan's BeforeCreate hook snapshots the seeded identity as origin.
	origin := scan.OriginAccountUID
	if origin == "" {
		t.Fatal("origin was not populated on insert")
	}

	ref := connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: "acct",
		FolderID:    "INBOX",
		ExternalID:  "9",
		LegacyUID:   9,
	}
	if err := h.updateStatusWithRef(scan, db.StatusReleased, "user:analyst", &ref); err != nil {
		t.Fatalf("updateStatusWithRef: %v", err)
	}

	var got db.Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if got.Status != db.StatusReleased {
		t.Errorf("status = %q, want RELEASED", got.Status)
	}
	if got.AccountUID != "acct:INBOX:9" || got.IMAPUID != 9 || got.IMAPMailbox != "INBOX" {
		t.Errorf("current identity = %q/%d/%q, want INBOX identity",
			got.AccountUID, got.IMAPUID, got.IMAPMailbox)
	}
	if got.OriginAccountUID != origin {
		t.Errorf("origin identity = %q, want unchanged %q", got.OriginAccountUID, origin)
	}
}
