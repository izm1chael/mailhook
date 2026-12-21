package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

const (
	// APITokenPrefix marks MailHook API tokens so they are recognizable in
	// logs and secret scanners.
	APITokenPrefix = "mh_"
	// apiTokenPrefixLen is how many leading characters are safe to display.
	apiTokenPrefixLen = 8
	// apiTokenLastUsedInterval bounds last_used_at writes: at most one per
	// token per interval, so busy automation cannot amplify database writes.
	apiTokenLastUsedInterval = 5 * time.Minute
)

// tokenAuthContextKey marks requests authenticated by an API token. The CSRF
// middleware skips its double-submit check for these: a token request carries
// no ambient cookie that a cross-site request could ride on.
const tokenAuthContextKey contextKey = "token_auth"

// GenerateAPIToken creates a new raw API token. The raw value is returned to
// the caller exactly once; only hash may be persisted.
func GenerateAPIToken() (raw, prefix, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	raw = APITokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return raw, TokenPrefix(raw), HashAPIToken(raw)
}

// HashAPIToken returns the lowercase hex SHA-256 digest stored for a token.
func HashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// TokenPrefix returns the display prefix (first 8 characters) of a raw token.
func TokenPrefix(raw string) string {
	if len(raw) < apiTokenPrefixLen {
		return raw
	}
	return raw[:apiTokenPrefixLen]
}

// RoleRank orders the built-in roles for privilege containment. Auditor and
// viewer are both read-only; auditor is ranked above viewer because it can
// read the audit trail. Unknown roles rank below every known role. It is
// exported for callers that must pick the highest privilege among roles
// (SCIM group role mapping).
func RoleRank(role string) int {
	switch role {
	case db.RoleAdmin:
		return 4
	case db.RoleAnalyst:
		return 3
	case db.RoleAuditor:
		return 2
	case db.RoleViewer:
		return 1
	default:
		return 0
	}
}

// RoleAtMost reports whether role is no more privileged than ceiling. Both
// roles must be valid; an unknown role never fits under a ceiling.
func RoleAtMost(role, ceiling string) bool {
	return db.ValidRole(role) && db.ValidRole(ceiling) && RoleRank(role) <= RoleRank(ceiling)
}

// roleRank is the unexported spelling kept for existing in-package callers.
func roleRank(role string) int { return RoleRank(role) }

// AssignableRoles returns the roles a caller with callerRole may grant to a
// token, most privileged first.
func AssignableRoles(callerRole string) []string {
	all := []string{db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor, db.RoleViewer}
	out := make([]string, 0, len(all))
	for _, role := range all {
		if RoleAtMost(role, callerRole) {
			out = append(out, role)
		}
	}
	return out
}

// APITokenAuth validates API tokens against the api_tokens table. Every
// request re-reads the owning user so a disabled account, an organization
// move, or a role demotion takes effect immediately instead of at expiry.
type APITokenAuth struct {
	gdb *db.DB

	mu       sync.Mutex
	lastUsed map[uint]time.Time // in-memory throttle for last_used_at writes
	now      func() time.Time   // test hook; nil means time.Now
}

// NewAPITokenAuth creates an authenticator backed by gdb.
func NewAPITokenAuth(gdb *db.DB) *APITokenAuth {
	return &APITokenAuth{gdb: gdb, lastUsed: make(map[uint]time.Time)}
}

func (a *APITokenAuth) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// Authenticate resolves a raw token to a Session. It returns false for an
// unknown token, an expired or revoked token, a missing/disabled user, a user
// in another organization, or a token role above the user's current role.
func (a *APITokenAuth) Authenticate(raw string) (*Session, bool) {
	if a == nil || a.gdb == nil || raw == "" {
		return nil, false
	}
	var tok db.APIToken
	if err := a.gdb.Where("token_hash = ?", HashAPIToken(raw)).First(&tok).Error; err != nil {
		return nil, false
	}
	now := a.clock()
	if tok.RevokedAt != nil {
		return nil, false
	}
	if tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt) {
		return nil, false
	}
	var user db.User
	if err := a.gdb.First(&user, tok.UserID).Error; err != nil {
		return nil, false
	}
	if user.Disabled || user.OrganizationID != tok.OrganizationID {
		return nil, false
	}
	// The token's role is the effective privilege; it is capped by the live
	// user role so a demotion immediately narrows every outstanding token.
	if !RoleAtMost(tok.Role, user.Role) {
		return nil, false
	}
	a.touchLastUsed(tok.ID, now)
	return &Session{
		UserID:         user.ID,
		OrganizationID: user.OrganizationID,
		Username:       user.Username,
		Role:           tok.Role,
		LastSeenAt:     now,
	}, true
}

// touchLastUsed records token usage at most once per interval. The in-memory
// check avoids issuing no-op writes for most requests; the conditional UPDATE
// keeps the guarantee atomic across races (only the first writer after the
// cutoff matches, the rest update zero rows).
func (a *APITokenAuth) touchLastUsed(id uint, now time.Time) {
	a.mu.Lock()
	if last, ok := a.lastUsed[id]; ok && now.Sub(last) < apiTokenLastUsedInterval {
		a.mu.Unlock()
		return
	}
	a.lastUsed[id] = now
	a.mu.Unlock()

	cutoff := now.Add(-apiTokenLastUsedInterval)
	_ = a.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.APIToken{}).
			Where("id = ? AND (last_used_at IS NULL OR last_used_at < ?)", id, cutoff).
			Update("last_used_at", now).Error
	})
}

// TokenAuthenticated reports whether the request was authenticated by an API
// token rather than a session cookie.
func TokenAuthenticated(r *http.Request) bool {
	v, _ := r.Context().Value(tokenAuthContextKey).(bool)
	return v
}
