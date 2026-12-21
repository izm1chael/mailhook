package pipeline

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"gorm.io/datatypes"
)

type retroTestFeeds struct{ hit bool }

func (f retroTestFeeds) LookupURL(string) (feed, threatType string, ok bool) {
	if f.hit {
		return "urlhaus", "malware", true
	}
	return "", "", false
}

func (f retroTestFeeds) LookupURLExact(u string) (string, string, bool) { return f.LookupURL(u) }

type retroTestNotifier struct{ calls int }

func (n *retroTestNotifier) NotifyRetroClawback(context.Context, *db.Scan, []db.URLHit) {
	n.calls++
}

type retroTestResolver struct{ actions connectors.Actions }

func (r retroTestResolver) GetActions(string) (connectors.Actions, bool) {
	return r.actions, r.actions != nil
}

// retroTestActions records provider moves. By default it returns the ref with a
// new destination identity; returnResult makes it return result verbatim.
type retroTestActions struct {
	moves        int
	result       connectors.MessageRef
	returnResult bool
	err          error
}

func (a *retroTestActions) MoveToQuarantine(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	a.moves++
	if a.err != nil {
		return ref, a.err
	}
	if a.returnResult {
		return a.result, nil
	}
	ref.FolderID = "Quarantine"
	ref.LegacyUID = 111
	ref.ExternalID = "111"
	return ref, nil
}

func (a *retroTestActions) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	return ref, nil
}
func (a *retroTestActions) DeleteMessage(context.Context, connectors.MessageRef) error { return nil }
func (a *retroTestActions) FlagMessage(context.Context, connectors.MessageRef) error   { return nil }
func (a *retroTestActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return nil
}
func (a *retroTestActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return nil
}

func newRetroTestDB(t *testing.T) *db.DB {
	t.Helper()
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "retro.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	return gdb
}

func seedRetroScan(t *testing.T, gdb *db.DB, status string) *db.Scan {
	t.Helper()
	scan := &db.Scan{
		AccountName:       "acct",
		IMAPUID:           10,
		IMAPMailbox:       "INBOX",
		AccountUID:        "acct:INBOX:10",
		Provider:          connectors.ProviderIMAP,
		ProviderMessageID: "10",
		ProviderFolderID:  "INBOX",
		From:              "sender@example.com",
		Subject:           "retro",
		Verdict:           db.VerdictClean,
		Status:            status,
		ScannedURLs:       datatypes.JSON(`["https://evil.example/payload"]`),
		CreatedAt:         time.Now(),
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("seed scan: %v", err)
	}
	return scan
}

func newRetroTestScanner(gdb *db.DB, feeds retroFeedLookup, notifier RetroNotifier, actions connectors.Actions) *RetroScanner {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewRetroScanner(gdb, feeds, notifier, nil, &config.Config{}, log, retroTestResolver{actions: actions})
}

func TestRetroClawbackQuarantinesAndNotifies(t *testing.T) {
	gdb := newRetroTestDB(t)
	scan := seedRetroScan(t, gdb, db.StatusInbox)
	actions := &retroTestActions{}
	notifier := &retroTestNotifier{}
	r := newRetroTestScanner(gdb, retroTestFeeds{hit: true}, notifier, actions)

	r.evaluate(context.Background(), scan)

	var got db.Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if got.Verdict != db.VerdictMalware || got.Status != db.StatusQuarantined {
		t.Errorf("verdict/status = %s/%s, want MALWARE/QUARANTINED", got.Verdict, got.Status)
	}
	if got.ProviderFolderID != "Quarantine" || got.ProviderMessageID != "111" || got.IMAPUID != 111 {
		t.Errorf("provider identity = %q/%q/%d, want Quarantine/111/111",
			got.ProviderFolderID, got.ProviderMessageID, got.IMAPUID)
	}
	if got.AccountUID != "acct:Quarantine:111" {
		t.Errorf("AccountUID = %q, want acct:Quarantine:111", got.AccountUID)
	}
	if notifier.calls != 1 {
		t.Errorf("notifier calls = %d, want 1", notifier.calls)
	}
	var audits []db.AuditLog
	if err := gdb.Where("scan_id = ? AND action = ?", scan.ID, db.ActionRetroQuarantine).Find(&audits).Error; err != nil {
		t.Fatalf("query audits: %v", err)
	}
	if len(audits) != 1 {
		t.Errorf("retro audit entries = %d, want 1", len(audits))
	}
}

func TestRetroClawbackSkipsAuditAndNotifyWhenRowLeftInbox(t *testing.T) {
	gdb := newRetroTestDB(t)
	// The user released or deleted the message while the sweep was running.
	scan := seedRetroScan(t, gdb, db.StatusDeleted)
	actions := &retroTestActions{}
	notifier := &retroTestNotifier{}
	r := newRetroTestScanner(gdb, retroTestFeeds{hit: true}, notifier, actions)

	r.clawback(context.Background(), scan, []db.URLHit{{URL: "https://evil.example/payload", Feed: "urlhaus", ThreatType: "malware"}})

	if actions.moves != 1 {
		t.Errorf("provider moves = %d, want 1 (move is attempted before the DB guard)", actions.moves)
	}
	if notifier.calls != 0 {
		t.Errorf("notifier calls = %d, want 0 for a superseded scan", notifier.calls)
	}
	var audits int64
	gdb.Model(&db.AuditLog{}).Where("scan_id = ?", scan.ID).Count(&audits)
	if audits != 0 {
		t.Errorf("audit entries = %d, want 0 for a superseded scan", audits)
	}
	var got db.Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if got.Status != db.StatusDeleted || got.Verdict != db.VerdictClean {
		t.Errorf("superseded row was modified: status=%s verdict=%s", got.Status, got.Verdict)
	}
}

func TestRetroClawbackKeepsIdentityWhenProviderReturnsEmptyRef(t *testing.T) {
	gdb := newRetroTestDB(t)
	scan := seedRetroScan(t, gdb, db.StatusInbox)
	actions := &retroTestActions{returnResult: true} // zero MessageRef
	notifier := &retroTestNotifier{}
	r := newRetroTestScanner(gdb, retroTestFeeds{hit: true}, notifier, actions)

	r.clawback(context.Background(), scan, []db.URLHit{{URL: "https://evil.example/payload", Feed: "urlhaus", ThreatType: "malware"}})

	var got db.Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if got.ProviderFolderID != "INBOX" || got.ProviderMessageID != "10" || got.IMAPUID != 10 {
		t.Errorf("empty provider response overwrote identity: %q/%q/%d",
			got.ProviderFolderID, got.ProviderMessageID, got.IMAPUID)
	}
	if got.AccountUID != "acct:INBOX:10" {
		t.Errorf("AccountUID = %q, want acct:INBOX:10 (unchanged)", got.AccountUID)
	}
	if got.Status != db.StatusQuarantined || got.Verdict != db.VerdictMalware {
		t.Errorf("verdict/status = %s/%s, want MALWARE/QUARANTINED", got.Verdict, got.Status)
	}
	if notifier.calls != 1 {
		t.Errorf("notifier calls = %d, want 1", notifier.calls)
	}
}

func TestRetroEvaluateNoHitLeavesMessage(t *testing.T) {
	gdb := newRetroTestDB(t)
	scan := seedRetroScan(t, gdb, db.StatusInbox)
	actions := &retroTestActions{}
	r := newRetroTestScanner(gdb, retroTestFeeds{hit: false}, &retroTestNotifier{}, actions)

	r.evaluate(context.Background(), scan)

	if actions.moves != 0 {
		t.Errorf("provider moves = %d, want 0 when the feed has no hit", actions.moves)
	}
}
