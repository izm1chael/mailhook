package handlers

import (
	"errors"
	"net/http"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/sandbox"
	"github.com/izm1chael/mailhook/web"
)

// sandboxJobRow joins a queue row with the lifecycle state of its scan so the
// admin page can show what the sandbox escalation actually did: the sample
// verdict and score come from the job, while the scan status tells whether the
// message ended up quarantined (or was released/deleted by an analyst).
type sandboxJobRow struct {
	db.SandboxJob
	ScanStatus  string
	ScanVerdict string
	Quarantined bool
}

// GetSandbox renders the sandbox dead-letter view. Only rows owned by the
// caller's organization are listed; the page is registered behind the admin
// role, like the other enterprise administration pages.
func (h *EnterpriseAdminHandler) GetSandbox(w http.ResponseWriter, r *http.Request) {
	orgID := h.organizationID(r)
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	q := h.gdb.Model(&db.SandboxJob{}).
		Where("organization_id = ? AND status IN ?", orgID, []string{db.SandboxJobDeadLetter, db.SandboxJobFailed})
	var total int64
	q.Count(&total)

	var jobs []db.SandboxJob
	q.Order("updated_at desc").Limit(limit).Offset(offset).Find(&jobs)

	// One query for all scans on the page: the job row stores the sample
	// verdict but not whether the escalated message left INBOX.
	scanIDs := make([]uint, 0, len(jobs))
	for i := range jobs {
		scanIDs = append(scanIDs, jobs[i].ScanID)
	}
	scanByID := make(map[uint]db.Scan, len(scanIDs))
	if len(scanIDs) > 0 {
		var scans []db.Scan
		if err := h.gdb.Select("id", "status", "verdict").
			Where("id IN ? AND organization_id = ?", scanIDs, orgID).
			Find(&scans).Error; err != nil {
			h.log.Warn("sandbox admin scan lookup failed", "err", err)
		}
		for _, scan := range scans {
			scanByID[scan.ID] = scan
		}
	}
	rows := make([]sandboxJobRow, len(jobs))
	for i := range jobs {
		rows[i] = sandboxJobRow{SandboxJob: jobs[i]}
		if scan, ok := scanByID[jobs[i].ScanID]; ok {
			rows[i].ScanStatus = scan.Status
			rows[i].ScanVerdict = scan.Verdict
			rows[i].Quarantined = scan.Status == db.StatusQuarantined
		}
	}

	web.Render(w, r, "sandbox_admin.html", map[string]interface{}{
		"CSRFToken": csrfFromRequest(h.middleware, w, r),
		"Jobs":      rows,
		"Total":     total,
		"Page":      page,
		"Limit":     limit,
		"Pages":     totalPages(total, limit),
		"Nav":       "enterprise",
	})
}

// ReplaySandbox handles POST /api/enterprise/sandbox/replay. The route is
// wrapped in RequireRole(admin) and CSRF; this handler enforces organization
// scoping and turns queue errors into API responses.
func (h *EnterpriseAdminHandler) ReplaySandbox(w http.ResponseWriter, r *http.Request) {
	id := parseUint(r.FormValue("id"))
	if id == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
		return
	}
	err := sandbox.ReplaySandboxJob(h.gdb, id, h.organizationID(r), actorFromRequest(r))
	switch {
	case errors.Is(err, sandbox.ErrJobNotFound):
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "sandbox job not found"})
	case errors.Is(err, sandbox.ErrJobNotReplayable):
		respondJSON(w, http.StatusConflict, map[string]string{"error": "only dead-lettered jobs can be replayed"})
	case err != nil:
		h.log.Error("sandbox replay failed", "job", id, "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "replay failed"})
	default:
		respondJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "id": id})
	}
}
