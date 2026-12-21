package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"

	"github.com/izm1chael/mailhook/db"
)

// sandboxMaxJobsPerMessage bounds how many attachments one message may hand to
// the sandbox. Detonation is expensive; a crafted email with hundreds of
// "dangerous" parts must not monopolise the sandbox.
const sandboxMaxJobsPerMessage = 5

// SandboxCandidate is one attachment selected for detonation.
type SandboxCandidate struct {
	Filename    string
	ContentType string
	Data        []byte
	SHA256      string
}

// SandboxEnqueuer schedules risky attachments for asynchronous detonation.
// The durable queue implementation lives in the sandbox package; the interface
// keeps the pipeline free of a sandbox->pipeline import cycle and testable with
// a fake.
type SandboxEnqueuer interface {
	EnqueueScan(ctx context.Context, scanID, organizationID uint, candidates []SandboxCandidate) (int, error)
}

// SetSandboxEnqueuer wires the durable detonation queue. A nil enqueuer (the
// default) disables sandbox submission for this pipeline.
func (p *Pipeline) SetSandboxEnqueuer(e SandboxEnqueuer) { p.sandbox = e }

// enqueueSandboxJobs resolves the persisted scan id and hands risky
// attachments to the queue. A failure is logged and never affects the mail
// verdict: detonation is an enrichment, not a gate on delivery.
func (p *Pipeline) enqueueSandboxJobs(ctx context.Context, scanRecord *db.Scan, email *Email, results []ScanResult, log *slog.Logger) {
	if p.sandbox == nil || scanRecord == nil {
		return
	}
	maxBytes := int64(0)
	if p.cfg != nil {
		maxBytes = p.cfg.SandboxMaxFileBytes
	}
	candidates := sandboxCandidates(email, results, maxBytes)
	if len(candidates) == 0 {
		return
	}
	scanID := scanRecord.ID
	if scanID == 0 {
		// The upsert's ON CONFLICT DO UPDATE path does not reliably return the
		// existing row id, so resolve it from the immutable dedup identity.
		if err := p.gdb.Model(&db.Scan{}).
			Where("account_uid = ? AND imap_uid = ?", scanRecord.AccountUID, scanRecord.IMAPUID).
			Pluck("id", &scanID).Error; err != nil {
			log.Warn("sandbox enqueue: scan id lookup failed", "err", err)
			return
		}
	}
	if scanID == 0 {
		log.Warn("sandbox enqueue skipped: scan id not resolved")
		return
	}
	n, err := p.sandbox.EnqueueScan(ctx, scanID, scanRecord.OrganizationID, candidates)
	if err != nil {
		log.Warn("sandbox enqueue failed", "err", err)
		return
	}
	if n > 0 {
		log.Info("sandbox jobs enqueued", "count", n)
	}
}

// sandboxRiskyFindings are the static-analysis tokens whose attachments are
// worth detonating. Ordinary signals (a PDF with a URI, an OOXML external
// link) stay out so the sandbox is reserved for active content.
var sandboxRiskyFindings = map[string]bool{
	// OLE / OOXML.
	"ole_macro": true, "ooxml_macro": true, "xlm_macro": true,
	"ole_autoexec": true, "ooxml_autoexec": true, "dde_field": true,
	"ole_embedded_executable": true, "ooxml_embedded_executable": true,
	// PDF.
	"pdf_javascript": true, "pdf_openaction": true, "pdf_aa": true,
	"pdf_launch": true, "pdf_embeddedfile": true, "pdf_richmedia": true,
	"pdf_obfuscated_name": true,
	// Archive inspection.
	"dangerous_archive_member": true, "archive_bomb": true, "malformed_archive": true,
}

// sandboxCandidates selects attachments worth detonating: dangerous
// extensions and files named by risky OLE, PDF or archive findings. Truncated
// attachments are skipped because a partial sample yields a misleading
// verdict, and the per-message cap keeps one crafted email from monopolising
// the sandbox.
func sandboxCandidates(email *Email, results []ScanResult, maxFileBytes int64) []SandboxCandidate {
	if email == nil {
		return nil
	}
	flagged := make(map[string]struct{})
	for _, r := range results {
		switch r.Scanner {
		case "oleinspect", "pdfinspect", "archiveinspect":
		default:
			continue
		}
		if r.Verdict == "clean" || r.Verdict == "skip" || len(r.Matches) == 0 {
			continue
		}
		var findings []struct {
			Filename string `json:"filename"`
			Token    string `json:"token"`
			Type     string `json:"type"` // archiveinspect uses type instead of token
		}
		if err := json.Unmarshal(r.Matches, &findings); err != nil {
			continue
		}
		for _, f := range findings {
			if !sandboxRiskyFindings[f.Token] && !sandboxRiskyFindings[f.Type] {
				continue
			}
			if name := strings.ToLower(strings.TrimSpace(f.Filename)); name != "" {
				flagged[name] = struct{}{}
			}
		}
	}

	var out []SandboxCandidate
	for _, att := range email.Attachments {
		if len(att.Raw) == 0 || att.Truncated {
			continue
		}
		if maxFileBytes > 0 && int64(len(att.Raw)) > maxFileBytes {
			continue
		}
		_, namedFinding := flagged[strings.ToLower(strings.TrimSpace(att.Filename))]
		if !att.IsDangerous && !namedFinding {
			continue
		}
		sha := strings.ToLower(strings.TrimSpace(att.SHA256))
		if sha == "" {
			sum := sha256.Sum256(att.Raw)
			sha = hex.EncodeToString(sum[:])
		}
		out = append(out, SandboxCandidate{
			Filename:    att.Filename,
			ContentType: att.ContentType,
			Data:        att.Raw,
			SHA256:      sha,
		})
		if len(out) >= sandboxMaxJobsPerMessage {
			break
		}
	}
	return out
}
