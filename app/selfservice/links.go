package selfservice

import (
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// LinkService mints self-service links for quarantined scans and persists the
// single-use token rows they are backed by. It is safe for concurrent use: every
// call creates its own token and row.
type LinkService struct {
	gdb     *db.DB
	signer  *Signer
	baseURL string
	log     *slog.Logger
	now     func() time.Time
}

// NewLinkService creates a LinkService. baseURL is the validated public origin
// (MAILHOOK_PUBLIC_BASE_URL); links are baseURL + /u/<purpose>/<token>.
func NewLinkService(gdb *db.DB, signer *Signer, baseURL string, log *slog.Logger) *LinkService {
	return &LinkService{
		gdb:     gdb,
		signer:  signer,
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		log:     log,
		now:     time.Now,
	}
}

// MintLinks returns the release and report links for one quarantined scan.
// Either value is empty when minting that link failed; the caller (a
// notification) then simply omits it.
func (s *LinkService) MintLinks(scan *db.Scan) (releaseURL, reportURL string) {
	if s == nil || s.gdb == nil || s.signer == nil || scan == nil || scan.ID == 0 || s.baseURL == "" {
		return "", ""
	}
	releaseURL, _ = s.mint(scan, PurposeRelease)
	reportURL, _ = s.mint(scan, PurposeReport)
	return releaseURL, reportURL
}

// mint signs one token and persists its jti. The token string is returned to
// the caller only; neither it nor the MAC is ever written to the database or a
// log line.
func (s *LinkService) mint(scan *db.Scan, purpose Purpose) (string, error) {
	now := s.now()
	token, pl, err := s.signer.Sign(purpose, scan.OrganizationID, scan.ID, now)
	if err != nil {
		s.warn("self-service link signing failed", purpose, scan.ID, err)
		return "", err
	}
	row := &db.UserActionToken{
		JTI:            pl.JTI,
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Purpose:        string(purpose),
		Recipient:      RecipientForScan(scan),
		ExpiresAt:      pl.Expires(),
		CreatedAt:      now,
	}
	if err := s.gdb.Write(func(tx *gorm.DB) error { return tx.Create(row).Error }); err != nil {
		s.warn("self-service token persist failed", purpose, scan.ID, err)
		return "", err
	}
	return s.baseURL + "/u/" + string(purpose) + "/" + token, nil
}

// warn logs a mint failure with ids only: the token is never logged.
func (s *LinkService) warn(msg string, purpose Purpose, scanID uint, err error) {
	if s.log == nil {
		return
	}
	s.log.Warn(msg, "purpose", string(purpose), "scan_id", scanID, "err", err)
}

// RecipientForScan picks the intended end-user recipient shown on the
// confirmation page: the first address of the message's To header, or empty
// when no parseable address is present.
func RecipientForScan(scan *db.Scan) string {
	if scan == nil {
		return ""
	}
	for _, part := range strings.Split(scan.To, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if addr, err := mail.ParseAddress(part); err == nil {
			return strings.ToLower(addr.Address)
		}
	}
	return ""
}
