package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// WithSession returns a context carrying sess. The HTTP middleware uses it to
// hand the session to handlers; tests and non-HTTP callers can use it directly.
func WithSession(ctx context.Context, sess *Session) context.Context {
	return context.WithValue(ctx, sessionContextKey, sess)
}

// Session represents an authenticated web session. The bearer token itself is
// never retained after Create returns; sessions are indexed by SHA-256(token).
type Session struct {
	UserID         uint
	OrganizationID uint
	Username       string
	Role           string
	IPAddr         string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	LastSeenAt     time.Time
}

const (
	defaultIdleTimeout = 4 * time.Hour
	// sessionTouchInterval bounds last_seen_at writes: at most one update per
	// session per minute per process, however many requests it serves.
	sessionTouchInterval = time.Minute
)

// Store manages web sessions. When a database is attached the sessions table is
// the single authority shared by every replica: Create inserts a row, Get reads
// it back joined with the live user, revocations delete rows, and Snapshot
// lists for the admin UI. That makes a logout on one replica effective on all
// of them and means no process ever writes its own view over the shared table.
//
// Without a database (unit tests, embedders) the store falls back to an
// in-process map. Both modes contain only token digests, so a leaked database
// or process dump does not disclose reusable bearer tokens.
//
// Rollout hazard: during the transition release an old replica still runs the
// previous code, whose shutdown (and hourly sweep) rewrites the whole sessions
// table from its in-memory snapshot - DELETE every row, then INSERT its own.
// Any session created on another replica after that old pod started is wiped,
// forcing one re-login. Deploy the transition release with a Recreate
// strategy, or accept that one forced re-login, before enabling rolling
// updates; once every replica runs this version the hazard is gone.
type Store struct {
	mu       sync.Mutex
	sessions map[string]*Session  // in-process fallback; unused once gdb is set
	touched  map[string]time.Time // last_seen_at throttle, keyed by token digest
	ttl      time.Duration
	gdb      *db.DB
	now      func() time.Time // test hook; nil means time.Now
}

// AttachDB makes gdb the authority for every session operation. Call once
// during startup, before serving requests. Sessions already held in the
// in-process fallback are not migrated: production attaches before any login.
func (s *Store) AttachDB(gdb *db.DB) {
	s.mu.Lock()
	s.gdb = gdb
	s.mu.Unlock()
}

func (s *Store) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// NewStore creates a session store with the given session lifetime.
func NewStore(ttl time.Duration) *Store {
	return &Store{
		sessions: make(map[string]*Session),
		touched:  make(map[string]time.Time),
		ttl:      ttl,
	}
}

// Create generates a legacy administrator session. New authentication code
// should call CreateUser so role and organization are preserved.
func (s *Store) Create(username, ip string) string {
	return s.CreateUser(0, 0, username, db.RoleAdmin, ip)
}

// CreateUser creates a role-aware session for a named database user. With a
// database attached the row is inserted immediately; there is no process-local
// copy to persist later.
func (s *Store) CreateUser(userID, organizationID uint, username, role, ip string) string {
	token := generateToken()
	digest := tokenDigest(token)
	now := s.clock()
	sess := &Session{
		UserID:         userID,
		OrganizationID: organizationID,
		Username:       username,
		Role:           role,
		IPAddr:         ip,
		CreatedAt:      now,
		ExpiresAt:      now.Add(s.ttl),
		LastSeenAt:     now,
	}
	s.mu.Lock()
	gdb := s.gdb
	if gdb == nil {
		s.sessions[digest] = sess
	}
	s.mu.Unlock()
	if gdb == nil {
		return token
	}
	row := db.Session{
		TokenHash:      digest,
		UserID:         sess.UserID,
		OrganizationID: sess.OrganizationID,
		Username:       sess.Username,
		Role:           sess.Role,
		IPAddr:         sess.IPAddr,
		CreatedAt:      sess.CreatedAt,
		LastSeenAt:     sess.LastSeenAt,
		ExpiresAt:      sess.ExpiresAt,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(&row).Error }); err != nil {
		return ""
	}
	return token
}

// sessionLookup is one re-validated session row joined with its live user.
type sessionLookup struct {
	UserID         uint
	OrganizationID uint
	Username       string
	Role           string
	IPAddr         string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	LastSeenAt     time.Time
}

func (row sessionLookup) session() *Session {
	return &Session{
		UserID:         row.UserID,
		OrganizationID: row.OrganizationID,
		Username:       row.Username,
		Role:           row.Role,
		IPAddr:         row.IPAddr,
		CreatedAt:      row.CreatedAt,
		ExpiresAt:      row.ExpiresAt,
		LastSeenAt:     row.LastSeenAt,
	}
}

// validSessionQuery selects sessions that are unexpired, not idle, owned by an
// existing enabled user, and whose stored role/organization still match that
// user. The last condition is what makes a demotion or organization move take
// effect immediately instead of at session expiry: a stale privilege snapshot
// is rejected rather than trusted or silently upgraded.
func validSessionQuery(gdb *db.DB, now time.Time) *gorm.DB {
	return gdb.Table("sessions").
		Select("sessions.user_id, sessions.ip_addr, sessions.created_at, sessions.last_seen_at, sessions.expires_at, "+
			"users.organization_id, users.username, users.role").
		Joins("JOIN users ON users.id = sessions.user_id").
		Where("sessions.expires_at > ?", now).
		Where("sessions.last_seen_at > ?", now.Add(-defaultIdleTimeout)).
		Where("users.disabled = ?", false).
		Where("sessions.role = users.role AND sessions.organization_id = users.organization_id")
}

// Get returns the session for the given bearer token if it exists and has not
// expired or gone idle. With a database attached this is one indexed query that
// also re-validates the session against the live user row.
func (s *Store) Get(token string) (*Session, bool) {
	if token == "" {
		return nil, false
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	gdb := s.gdb
	if gdb == nil {
		defer s.mu.Unlock()
		sess, ok := s.sessions[digest]
		if !ok {
			return nil, false
		}
		now := s.clock()
		if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > defaultIdleTimeout {
			delete(s.sessions, digest)
			return nil, false
		}
		return sess, true
	}
	s.mu.Unlock()

	now := s.clock()
	var row sessionLookup
	res := validSessionQuery(gdb, now).
		Where("sessions.token = ?", digest).
		Limit(1).
		Scan(&row)
	if res.Error != nil || res.RowsAffected == 0 {
		return nil, false
	}
	return row.session(), true
}

// Touch updates LastSeenAt so an active session does not go idle. Writes are
// throttled to at most one per session per minute per process; the conditional
// UPDATE keeps that guarantee across replicas as well.
func (s *Store) Touch(token string) {
	if token == "" {
		return
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	gdb := s.gdb
	if gdb == nil {
		if sess, ok := s.sessions[digest]; ok {
			sess.LastSeenAt = s.clock()
		}
		s.mu.Unlock()
		return
	}
	now := s.clock()
	if last, ok := s.touched[digest]; ok && now.Sub(last) < sessionTouchInterval {
		s.mu.Unlock()
		return
	}
	s.touched[digest] = now
	s.mu.Unlock()

	cutoff := now.Add(-sessionTouchInterval)
	_ = gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.Session{}).
			Where("token = ? AND last_seen_at < ?", digest, cutoff).
			Update("last_seen_at", now).Error
	})
}

// DeleteAll removes all active sessions. Call after a password change to force re-login.
func (s *Store) DeleteAll() {
	s.mu.Lock()
	s.sessions = make(map[string]*Session)
	s.touched = make(map[string]time.Time)
	gdb := s.gdb
	s.mu.Unlock()
	if gdb != nil {
		_ = gdb.Write(func(tx *gorm.DB) error {
			return tx.Where("1 = 1").Delete(&db.Session{}).Error
		})
	}
}

// DeleteUser removes every active session belonging to a named database user.
// It returns the number of sessions revoked so administrative audit records can
// distinguish a successful no-op from an actual revocation.
func (s *Store) DeleteUser(userID uint) int {
	if userID == 0 {
		return 0
	}
	s.mu.Lock()
	gdb := s.gdb
	revoked := 0
	for digest, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, digest)
			delete(s.touched, digest)
			revoked++
		}
	}
	s.mu.Unlock()
	if gdb == nil {
		return revoked
	}
	err := gdb.Write(func(tx *gorm.DB) error {
		res := tx.Where("user_id = ?", userID).Delete(&db.Session{})
		if res.Error != nil {
			return res.Error
		}
		revoked = int(res.RowsAffected)
		return nil
	})
	if err != nil {
		return 0
	}
	return revoked
}

// Snapshot returns detached copies of all valid sessions, newest activity
// first. With a database attached it lists the shared table, so every replica
// sees the same sessions. The bearer token and its digest are intentionally
// omitted from the result.
func (s *Store) Snapshot() []Session {
	s.mu.Lock()
	gdb := s.gdb
	if gdb == nil {
		defer s.mu.Unlock()
		now := s.clock()
		out := make([]Session, 0, len(s.sessions))
		for digest, sess := range s.sessions {
			if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > defaultIdleTimeout {
				delete(s.sessions, digest)
				continue
			}
			out = append(out, *sess)
		}
		return out
	}
	s.mu.Unlock()

	var rows []sessionLookup
	res := validSessionQuery(gdb, s.clock()).
		Order("sessions.last_seen_at DESC").
		Scan(&rows)
	if res.Error != nil {
		return nil
	}
	out := make([]Session, 0, len(rows))
	for _, row := range rows {
		out = append(out, *row.session())
	}
	return out
}

// Delete removes the session (logout).
func (s *Store) Delete(token string) {
	if token == "" {
		return
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	delete(s.sessions, digest)
	delete(s.touched, digest)
	gdb := s.gdb
	s.mu.Unlock()
	if gdb != nil {
		_ = gdb.Write(func(tx *gorm.DB) error {
			return tx.Where("token = ?", digest).Delete(&db.Session{}).Error
		})
	}
}

// Sweep removes all expired and idle sessions. With a database attached it only
// deletes rows: the table is shared, so there is no process snapshot to write.
func (s *Store) Sweep() {
	s.mu.Lock()
	gdb := s.gdb
	now := s.clock()
	if gdb == nil {
		defer s.mu.Unlock()
		for digest, sess := range s.sessions {
			if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > defaultIdleTimeout {
				delete(s.sessions, digest)
			}
		}
		return
	}
	// Throttle entries older than the interval can no longer suppress a write.
	for digest, at := range s.touched {
		if now.Sub(at) >= sessionTouchInterval {
			delete(s.touched, digest)
		}
	}
	s.mu.Unlock()

	_ = gdb.Write(func(tx *gorm.DB) error {
		return tx.Where("expires_at <= ? OR last_seen_at <= ?", now, now.Add(-defaultIdleTimeout)).
			Delete(&db.Session{}).Error
	})
}

// TTL returns the configured session lifetime.
func (s *Store) TTL() time.Duration { return s.ttl }

// SweepLoop runs Sweep on a ticker until ctx is cancelled. It is pure garbage
// collection of expired rows; it never writes one process's session view over
// the shared table.
func (s *Store) SweepLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.Sweep()
		case <-ctx.Done():
			return
		}
	}
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func generateToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
