package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/db"
	"golang.org/x/time/rate"
	"gorm.io/gorm"
)

// SCIMTokenPrefix marks MailHook SCIM provisioning tokens so they are
// recognizable in logs and secret scanners.
const SCIMTokenPrefix = "mhs_"

const (
	// scimTokenPrefixLen is how many leading characters are safe to display.
	scimTokenPrefixLen = 8
	// scimTokenLastUsedInterval bounds last_used_at writes exactly like the
	// API token throttle: at most one write per token per interval.
	scimTokenLastUsedInterval = 5 * time.Minute
	// SCIM automation is chatty (an IdP may reconcile thousands of users), so
	// the per-token bucket is far more generous than the login limiter.
	defaultSCIMTokenRate  = rate.Limit(50)
	defaultSCIMTokenBurst = 100
)

// SCIM provisioning scopes. A token with no scopes is treated as unrestricted
// (legacy/full-access); tokens created through the settings API always carry an
// explicit list.
const (
	SCIMScopeUsersRead   = "users:read"
	SCIMScopeUsersWrite  = "users:write"
	SCIMScopeGroupsRead  = "groups:read"
	SCIMScopeGroupsWrite = "groups:write"
)

// SCIMScopes returns every supported provisioning scope.
func SCIMScopes() []string {
	return []string{SCIMScopeUsersRead, SCIMScopeUsersWrite, SCIMScopeGroupsRead, SCIMScopeGroupsWrite}
}

// ValidSCIMScope reports whether scope is a supported provisioning scope.
func ValidSCIMScope(scope string) bool {
	switch scope {
	case SCIMScopeUsersRead, SCIMScopeUsersWrite, SCIMScopeGroupsRead, SCIMScopeGroupsWrite:
		return true
	}
	return false
}

// ParseSCIMScopes splits a stored scope list (comma or space separated) and
// drops duplicates, unknown values and empty items.
func ParseSCIMScopes(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	out := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		scope := strings.ToLower(strings.TrimSpace(field))
		if scope == "" || seen[scope] || !ValidSCIMScope(scope) {
			continue
		}
		seen[scope] = true
		out = append(out, scope)
	}
	return out
}

// GenerateSCIMToken creates a new raw SCIM provisioning token. The raw value is
// returned to the caller exactly once; only hash may be persisted.
func GenerateSCIMToken() (raw, prefix, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	raw = SCIMTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return raw, TokenPrefix(raw), HashAPIToken(raw)
}

// SCIMPrincipal is the authenticated SCIM client behind one bearer token.
type SCIMPrincipal struct {
	TokenID        uint
	Name           string
	OrganizationID uint
	Scopes         []string
}

// HasScope reports whether the principal may use scope. An empty scope list
// means unrestricted, so existing tokens keep working after scopes are added.
func (p *SCIMPrincipal) HasScope(scope string) bool {
	if p == nil {
		return false
	}
	if len(p.Scopes) == 0 {
		return true
	}
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

const scimPrincipalContextKey contextKey = "scim_principal"

// SCIMPrincipalFromContext returns the authenticated SCIM principal, if any.
func SCIMPrincipalFromContext(r *http.Request) *SCIMPrincipal {
	p, _ := r.Context().Value(scimPrincipalContextKey).(*SCIMPrincipal)
	return p
}

// SCIMTokenAuth validates SCIM bearer tokens against the scim_tokens table.
// Every request re-reads the owning organization so a disabled organization,
// a revoked token or an expiry takes effect immediately.
//
// It is deliberately bearer-only: session cookies, X-API-Key and query-string
// tokens are never accepted, so a browser session cannot be turned into a
// provisioning credential.
type SCIMTokenAuth struct {
	gdb *db.DB

	mu       sync.Mutex
	lastUsed map[uint]time.Time // in-memory throttle for last_used_at writes
	buckets  map[uint]*rate.Limiter
	now      func() time.Time // test hook; nil means time.Now

	failLimiter *LoginRateLimiter
	tokenLimit  rate.Limit
	tokenBurst  int
}

// NewSCIMTokenAuth creates an authenticator backed by gdb with its own failure
// limiter (the login limiter is never shared, so a SCIM brute force cannot lock
// operators out of the UI). The limiter uses the shared database when one is
// attached, so the budget is not multiplied by the replica count.
func NewSCIMTokenAuth(gdb *db.DB) *SCIMTokenAuth {
	failLimiter := NewLoginRateLimiter()
	if gdb != nil {
		failLimiter.AttachDB(gdb)
	}
	return &SCIMTokenAuth{
		gdb:         gdb,
		lastUsed:    make(map[uint]time.Time),
		buckets:     make(map[uint]*rate.Limiter),
		failLimiter: failLimiter,
		tokenLimit:  defaultSCIMTokenRate,
		tokenBurst:  defaultSCIMTokenBurst,
	}
}

// SetNow overrides the clock (tests only).
func (a *SCIMTokenAuth) SetNow(fn func() time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.now = fn
	a.mu.Unlock()
}

// SetTokenRate overrides the per-token bucket (tests and unusual deployments).
func (a *SCIMTokenAuth) SetTokenRate(limit rate.Limit, burst int) {
	if a == nil || limit <= 0 || burst < 1 {
		return
	}
	a.mu.Lock()
	a.tokenLimit, a.tokenBurst = limit, burst
	a.buckets = make(map[uint]*rate.Limiter)
	a.mu.Unlock()
}

// Sweep drops idle rate-limit buckets. Call periodically like the login
// limiter; it is safe to run concurrently with requests.
func (a *SCIMTokenAuth) Sweep() {
	if a == nil {
		return
	}
	a.mu.Lock()
	for id, bucket := range a.buckets {
		if bucket.Tokens() >= float64(bucket.Burst()) {
			delete(a.buckets, id)
		}
	}
	a.mu.Unlock()
	if a.failLimiter != nil {
		a.failLimiter.Sweep()
	}
}

func (a *SCIMTokenAuth) clock() time.Time {
	a.mu.Lock()
	now := a.now
	a.mu.Unlock()
	if now != nil {
		return now()
	}
	return time.Now()
}

// Authenticate resolves a raw token to a principal. It returns false for an
// unknown token, a revoked or expired token, a missing/disabled organization.
func (a *SCIMTokenAuth) Authenticate(raw string) (*SCIMPrincipal, bool) {
	if a == nil || a.gdb == nil || raw == "" {
		return nil, false
	}
	var tok db.SCIMToken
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
	var org db.Organization
	if err := a.gdb.First(&org, tok.OrganizationID).Error; err != nil || !org.Enabled {
		return nil, false
	}
	a.touchLastUsed(tok.ID, now)
	return &SCIMPrincipal{
		TokenID:        tok.ID,
		Name:           tok.Name,
		OrganizationID: tok.OrganizationID,
		Scopes:         ParseSCIMScopes(tok.Scopes),
	}, true
}

// touchLastUsed records token usage at most once per interval. The in-memory
// check avoids no-op writes for most requests; the conditional UPDATE keeps the
// guarantee atomic across races (only the first writer after the cutoff matches).
func (a *SCIMTokenAuth) touchLastUsed(id uint, now time.Time) {
	a.mu.Lock()
	if last, ok := a.lastUsed[id]; ok && now.Sub(last) < scimTokenLastUsedInterval {
		a.mu.Unlock()
		return
	}
	a.lastUsed[id] = now
	a.mu.Unlock()

	cutoff := now.Add(-scimTokenLastUsedInterval)
	_ = a.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.SCIMToken{}).
			Where("id = ? AND (last_used_at IS NULL OR last_used_at < ?)", id, cutoff).
			Update("last_used_at", now).Error
	})
}

// Require wraps next with SCIM bearer authentication. m supplies the client IP
// (it may be nil in tests). Failed attempts are throttled under the scim:<ip>
// namespace and successful requests under a per-token bucket; both answer 429
// with Retry-After.
func (a *SCIMTokenAuth) Require(m *Middleware, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := ""
		if m != nil {
			ip = m.ClientIP(r)
		} else {
			ip = strings.TrimSpace(r.RemoteAddr)
		}
		failKey := "scim:" + ip
		raw, presented := scimBearerToken(r)
		if !presented || raw == "" {
			if !a.failAllowed(w, failKey) {
				return
			}
			writeSCIMAuthError(w, http.StatusUnauthorized, "a bearer token is required")
			return
		}
		if !a.failAllowed(w, failKey) {
			return
		}
		principal, ok := a.Authenticate(raw)
		if !ok {
			writeSCIMAuthError(w, http.StatusUnauthorized, "the bearer token is invalid, revoked or expired")
			return
		}
		if a.failLimiter != nil {
			a.failLimiter.Reset(failKey)
		}
		if !a.allowToken(principal.TokenID) {
			w.Header().Set("Retry-After", "1")
			writeSCIMAuthError(w, http.StatusTooManyRequests, "provisioning rate limit exceeded")
			return
		}
		ctx := context.WithValue(r.Context(), scimPrincipalContextKey, principal)
		next(w, r.WithContext(ctx))
	}
}

// failAllowed reserves one failed-attempt slot, answering 429 when the bucket
// is locked out. It returns false when the response has already been written.
func (a *SCIMTokenAuth) failAllowed(w http.ResponseWriter, key string) bool {
	if a.failLimiter == nil {
		return true
	}
	allowed, retryAfter := a.failLimiter.Allow(key)
	if allowed {
		return true
	}
	seconds := int(retryAfter.Seconds() + 0.5)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeSCIMAuthError(w, http.StatusTooManyRequests, "too many failed provisioning attempts")
	return false
}

func (a *SCIMTokenAuth) allowToken(id uint) bool {
	a.mu.Lock()
	limit, burst := a.tokenLimit, a.tokenBurst
	bucket := a.buckets[id]
	if bucket == nil {
		bucket = rate.NewLimiter(limit, burst)
		a.buckets[id] = bucket
	}
	a.mu.Unlock()
	return bucket.Allow()
}

// scimBearerToken extracts only the Authorization: Bearer credential. Every
// other carrier (cookie, X-API-Key, query parameter) is ignored by design.
func scimBearerToken(r *http.Request) (raw string, presented bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	const bearer = "bearer "
	if len(header) < len(bearer) || !strings.EqualFold(header[:len(bearer)], bearer) {
		return "", false
	}
	return strings.TrimSpace(header[len(bearer):]), true
}

// writeSCIMAuthError emits a minimal SCIM Error document. It lives in auth so
// authentication failures never depend on the handlers package.
func writeSCIMAuthError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/scim+json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
	}
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"%d","detail":%q}`, status, detail)
}
