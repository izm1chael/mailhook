package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/selfservice"
	"github.com/izm1chael/mailhook/util"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
)

const (
	// selfServiceIPLimit bounds all public self-service requests from one IP
	// per minute; selfServiceTokenLimit bounds requests for one token, so a
	// leaked link cannot be hammered.
	selfServiceIPLimit    = 60
	selfServiceTokenLimit = 10
	// selfServiceSubjectMax bounds the subject shown on the confirmation page.
	selfServiceSubjectMax = 300
)

// errSelfServiceMismatch marks a signed token whose stored row disagrees with
// its payload (org, scan, purpose or expiry). It is never shown to the user:
// every token failure renders the same 404.
var errSelfServiceMismatch = errors.New("self-service token row does not match its payload")

// SelfServiceHandler serves the public, token-authenticated confirmation pages
// for releasing a quarantined message or reporting it as phishing. Nothing
// here trusts the token alone: the signed payload is matched against the
// persisted UserActionToken row and the scan it names, in that organization.
type SelfServiceHandler struct {
	gdb     *db.DB
	signer  *selfservice.Signer
	intake  *db.ReportIntake
	actions *ActionsHandler
	cfg     *config.Config
	log     *slog.Logger

	// links mints the links embedded in notifications (notify.LinkMinter).
	// It shares the signer above and is nil when self-service is disabled.
	links *selfservice.LinkService

	clientIP     func(*http.Request) string
	ipLimiter    *reportRateLimiter
	tokenLimiter *reportRateLimiter
	now          func() time.Time
}

// NewSelfServiceHandler creates the public handler. When self-service is
// disabled the handler is still constructible (it answers the uniform 404),
// so routes never depend on configuration.
func NewSelfServiceHandler(
	gdb *db.DB,
	intake *db.ReportIntake,
	actions *ActionsHandler,
	cfg *config.Config,
	log *slog.Logger,
) (*SelfServiceHandler, error) {
	h := &SelfServiceHandler{
		gdb:          gdb,
		intake:       intake,
		actions:      actions,
		cfg:          cfg,
		log:          log,
		clientIP:     remoteClientIP,
		ipLimiter:    newReportRateLimiter(selfServiceIPLimit),
		tokenLimiter: newReportRateLimiter(selfServiceTokenLimit),
		now:          time.Now,
	}
	if cfg == nil || !cfg.SelfServiceEnabled {
		return h, nil
	}
	signer, err := selfservice.NewSigner(cfg.UserActionKey, cfg.UserActionPreviousKeys, cfg.UserActionTTL)
	if err != nil {
		return nil, err
	}
	h.signer = signer
	h.links = selfservice.NewLinkService(gdb, signer, cfg.PublicBaseURL, log)
	return h, nil
}

// MintLinks implements notify.LinkMinter: it mints the release and report
// links included in a quarantine notification.
func (h *SelfServiceHandler) MintLinks(scan *db.Scan) (releaseURL, reportURL string) {
	if h == nil || h.links == nil {
		return "", ""
	}
	return h.links.MintLinks(scan)
}

// SetClientIP overrides how the caller's address is derived. main passes the
// auth middleware's proxy-aware resolver; tests use the default.
func (h *SelfServiceHandler) SetClientIP(fn func(*http.Request) string) {
	if fn != nil {
		h.clientIP = fn
	}
}

// remoteClientIP returns the direct peer address. It never trusts
// X-Forwarded-For: without an explicit trusted-proxy configuration that header
// is attacker-controlled.
func remoteClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// enabled reports whether self-service is configured.
func (h *SelfServiceHandler) enabled() bool {
	return h != nil && h.signer != nil && h.cfg != nil && h.cfg.SelfServiceEnabled
}

// publicHeaders shields the token-bearing pages: no referrer leaves the page
// (the token is in the path) and no crawler indexes it.
func (h *SelfServiceHandler) publicHeaders(w http.ResponseWriter) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}

// notFound is the only response for an invalid, expired, foreign or
// wrong-purpose token. Every case writes the same body and status so an
// attacker cannot probe token validity.
func (h *SelfServiceHandler) notFound(w http.ResponseWriter) {
	http.Error(w, "not found", http.StatusNotFound)
}

// allow applies the per-IP and per-token fixed-window limits, writing 429 with
// Retry-After when either is exhausted.
func (h *SelfServiceHandler) allow(w http.ResponseWriter, r *http.Request) bool {
	token := r.PathValue("token")
	for _, check := range []struct {
		limiter *reportRateLimiter
		key     string
	}{
		{h.ipLimiter, "ip:" + h.clientIP(r)},
		{h.tokenLimiter, "token:" + tokenDigest(token)},
	} {
		if ok, retry := check.limiter.allow(check.key); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds()+0.5)))
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return false
		}
	}
	return true
}

// tokenDigest is the rate-limit key for a token: a short hash, never the token
// itself (it must not appear in logs or memory dumps as a reusable secret).
func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// selfServiceTarget is a verified token together with the rows it names.
type selfServiceTarget struct {
	payload selfservice.Payload
	token   *db.UserActionToken
	scan    *db.Scan
}

// handled reports whether the link was already used or the message is no
// longer quarantined (for release), so the page shows the handled state
// instead of a confirm form that cannot succeed.
func (t *selfServiceTarget) handled() bool {
	if t.token.ActionedAt != nil {
		return true
	}
	return t.payload.Purpose == selfservice.PurposeRelease && t.scan.Status != db.StatusQuarantined
}

// resolve verifies the signature and then binds it to the stored row and scan.
// The scan is loaded as a metadata row only: message content lives in the EML
// store and the body index, which this page never touches.
func (h *SelfServiceHandler) resolve(token string, purpose selfservice.Purpose) (*selfServiceTarget, error) {
	payload, err := h.signer.Verify(token, purpose, h.now())
	if err != nil {
		return nil, err
	}
	var row db.UserActionToken
	if err := h.gdb.Where("jti = ?", payload.JTI).First(&row).Error; err != nil {
		return nil, err
	}
	if row.OrganizationID != payload.OrgID || row.ScanID != payload.ScanID ||
		row.Purpose != string(purpose) || row.ExpiresAt.Unix() != payload.ExpiresAt {
		return nil, errSelfServiceMismatch
	}
	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", payload.OrgID).First(&scan, payload.ScanID).Error; err != nil {
		return nil, err
	}
	return &selfServiceTarget{payload: payload, token: &row, scan: &scan}, nil
}

// pageState is the per-render outcome of a GET or POST.
type pageState struct {
	Confirm   string // hidden confirm nonce; empty once the action is done
	Handled   bool
	Done      bool
	Released  bool
	Reported  bool
	Duplicate bool
}

// GetRelease handles GET /u/release/{token}.
func (h *SelfServiceHandler) GetRelease(w http.ResponseWriter, r *http.Request) {
	h.show(w, r, selfservice.PurposeRelease)
}

// GetReport handles GET /u/report/{token}.
func (h *SelfServiceHandler) GetReport(w http.ResponseWriter, r *http.Request) {
	h.show(w, r, selfservice.PurposeReport)
}

func (h *SelfServiceHandler) show(w http.ResponseWriter, r *http.Request, purpose selfservice.Purpose) {
	h.publicHeaders(w)
	if !h.enabled() || !h.allow(w, r) {
		if !h.enabled() {
			h.notFound(w)
		}
		return
	}
	target, err := h.resolve(r.PathValue("token"), purpose)
	if err != nil {
		h.notFound(w)
		return
	}
	if target.handled() {
		h.render(w, r, target, pageState{Handled: true})
		return
	}
	h.render(w, r, target, pageState{Confirm: h.signer.ConfirmNonce(target.payload.JTI)})
}

// PostRelease handles POST /u/release/{token}.
func (h *SelfServiceHandler) PostRelease(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, selfservice.PurposeRelease)
}

// PostReport handles POST /u/report/{token}.
func (h *SelfServiceHandler) PostReport(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, selfservice.PurposeReport)
}

// act is the shared confirmation path: rate limit, verify the token and the
// confirm nonce, refuse a second use, then perform the one-time action.
func (h *SelfServiceHandler) act(w http.ResponseWriter, r *http.Request, purpose selfservice.Purpose) {
	h.publicHeaders(w)
	if !h.enabled() {
		h.notFound(w)
		return
	}
	if !h.allow(w, r) {
		return
	}
	target, err := h.resolve(r.PathValue("token"), purpose)
	if err != nil {
		h.notFound(w)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !h.signer.VerifyConfirmNonce(target.payload.JTI, r.PostFormValue("confirm")) {
		http.Error(w, "confirmation required", http.StatusForbidden)
		return
	}
	if target.handled() {
		http.Error(w, "already handled", http.StatusConflict)
		return
	}
	now := h.now()
	if purpose == selfservice.PurposeRelease {
		h.submitRelease(w, r, target, now)
		return
	}
	h.submitReport(w, r, target, now)
}

// submitRelease consumes the token and records a pending ReleaseRequest in one
// transaction, then applies auto-approval when the operator enabled it.
func (h *SelfServiceHandler) submitRelease(w http.ResponseWriter, r *http.Request, target *selfServiceTarget, now time.Time) {
	if target.scan.Status != db.StatusQuarantined {
		http.Error(w, "already handled", http.StatusConflict)
		return
	}
	var request *db.ReleaseRequest
	_, err := h.gdb.ClaimUserActionToken(target.payload.JTI, now, func(tx *gorm.DB, token *db.UserActionToken) error {
		request = &db.ReleaseRequest{
			OrganizationID: token.OrganizationID,
			ScanID:         token.ScanID,
			TokenID:        token.ID,
			RequestedBy:    token.Recipient,
			Source:         db.ReleaseRequestSourceUser,
			Status:         db.ReleaseRequestPending,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := tx.Create(request).Error; err != nil {
			return err
		}
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: token.OrganizationID,
			ScanID:         token.ScanID,
			Action:         db.ActionReleaseRequested,
			Actor:          "end-user",
			Note:           "release requested via self-service link " + shortJTI(token.JTI),
			CreatedAt:      now,
		})
	})
	if errors.Is(err, db.ErrUserActionAlreadyHandled) {
		http.Error(w, "already handled", http.StatusConflict)
		return
	}
	if err != nil {
		h.log.Error("self-service release request failed", "scan_id", target.scan.ID, "err", err)
		http.Error(w, "request failed", http.StatusInternalServerError)
		return
	}
	released := false
	if h.cfg != nil && h.cfg.SelfServiceAutoApprove {
		released = autoApproveRelease(r.Context(), h.gdb, h.actions, h.cfg, h.log, request, target.scan)
	}
	h.render(w, r, target, pageState{Done: true, Released: released})
}

// submitReport consumes the token and hands the message to the shared report
// intake with the end-user source. The intake deduplicates repeated reports of
// the same message, so a resent notification cannot create duplicate rows.
func (h *SelfServiceHandler) submitReport(w http.ResponseWriter, r *http.Request, target *selfServiceTarget, now time.Time) {
	token, err := h.gdb.ClaimUserActionToken(target.payload.JTI, now, nil)
	if errors.Is(err, db.ErrUserActionAlreadyHandled) {
		http.Error(w, "already handled", http.StatusConflict)
		return
	}
	if err != nil {
		h.log.Error("self-service report claim failed", "scan_id", target.scan.ID, "err", err)
		http.Error(w, "request failed", http.StatusInternalServerError)
		return
	}
	_, created, err := h.intake.Intake(db.ReportSubmission{
		OrganizationID: token.OrganizationID,
		ScanID:         token.ScanID,
		ReporterEmail:  token.Recipient,
		Source:         db.ReportSourceEndUser,
		Note:           "reported via self-service link",
		ReportedAt:     now,
	}, "end-user")
	if err != nil {
		// Nothing was recorded: give the link back so the user can retry. The
		// persisted claim time is used (not the local now) so the CAS matches
		// the stored timestamp exactly on coarser-precision databases.
		if token.ActionedAt != nil {
			if revertErr := h.gdb.RevertUserActionToken(token.ID, *token.ActionedAt); revertErr != nil {
				h.log.Error("self-service token revert failed", "token_id", token.ID, "err", revertErr)
			}
		}
		h.log.Error("self-service report intake failed", "scan_id", token.ScanID, "err", err)
		http.Error(w, "request failed", http.StatusInternalServerError)
		return
	}
	if err := h.gdb.AppendAudit(&db.AuditLog{
		OrganizationID: token.OrganizationID,
		ScanID:         token.ScanID,
		Action:         db.ActionPhishReported,
		Actor:          "end-user",
		Note:           "phishing reported via self-service link " + shortJTI(token.JTI),
		CreatedAt:      now,
	}); err != nil {
		h.log.Error("self-service report audit failed", "scan_id", token.ScanID, "err", err)
	}
	h.render(w, r, target, pageState{Done: true, Reported: true, Duplicate: !created})
}

// render executes the public template with metadata only.
func (h *SelfServiceHandler) render(w http.ResponseWriter, r *http.Request, target *selfServiceTarget, state pageState) {
	data := map[string]interface{}{
		"Kind":          string(target.payload.Purpose),
		"From":          target.scan.From,
		"Subject":       util.TruncateString(target.scan.Subject, selfServiceSubjectMax),
		"QuarantinedAt": target.scan.CreatedAt,
		"Recipient":     target.token.Recipient,
		"Confirm":       state.Confirm,
		"Handled":       state.Handled,
		"Done":          state.Done,
		"Released":      state.Released,
		"Reported":      state.Reported,
		"Duplicate":     state.Duplicate,
	}
	web.Render(w, r, "selfservice.html", data)
}

// shortJTI is the loggable token identifier: a prefix of the random jti. The
// token itself and its MAC are never logged.
func shortJTI(jti string) string {
	if len(jti) > 8 {
		return jti[:8]
	}
	return jti
}
