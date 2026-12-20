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

// Store manages in-memory sessions with optional DB persistence across restarts.
// Both the in-memory index and database contain only token digests, so a leaked
// database or process dump does not disclose reusable bearer tokens.
type Store struct {
	mu       sync.Mutex
	sessions map[string]*Session // keyed by lowercase hex SHA-256 token digest
	ttl      time.Duration
	gdb      *db.DB // optional: when set, revocations are persisted immediately
	// persistMu serializes database writes. PersistToDB snapshots memory and
	// then rewrites the table; without this lock a revocation racing it could
	// delete the row first and have the stale snapshot re-insert it.
	persistMu sync.Mutex
}

// AttachDB makes the store persist revocations (logout, user revoke, revoke-all)
// to the sessions table as they happen, instead of only at shutdown. Call once
// during startup, before serving requests.
func (s *Store) AttachDB(gdb *db.DB) {
	s.mu.Lock()
	s.gdb = gdb
	s.mu.Unlock()
}

const defaultIdleTimeout = 4 * time.Hour

// NewStore creates a session store with the given session lifetime.
func NewStore(ttl time.Duration) *Store {
	return &Store{
		sessions: make(map[string]*Session),
		ttl:      ttl,
	}
}

// Create generates a legacy administrator session. New authentication code
// should call CreateUser so role and organization are preserved.
func (s *Store) Create(username, ip string) string {
	return s.CreateUser(0, 0, username, db.RoleAdmin, ip)
}

// CreateUser creates a role-aware session for a named database user.
func (s *Store) CreateUser(userID, organizationID uint, username, role, ip string) string {
	token := generateToken()
	digest := tokenDigest(token)
	now := time.Now()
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
	s.sessions[digest] = sess
	s.mu.Unlock()
	return token
}

// Get returns the session for the given bearer token if it exists and has not
// expired or gone idle.
func (s *Store) Get(token string) (*Session, bool) {
	if token == "" {
		return nil, false
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[digest]
	if !ok {
		return nil, false
	}
	now := time.Now()
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > defaultIdleTimeout {
		delete(s.sessions, digest)
		return nil, false
	}
	return sess, true
}

// Touch updates the LastSeenAt timestamp for the session, preventing idle expiry.
func (s *Store) Touch(token string) {
	if token == "" {
		return
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	if sess, ok := s.sessions[digest]; ok {
		sess.LastSeenAt = time.Now()
	}
	s.mu.Unlock()
}

// DeleteAll removes all active sessions. Call after a password change to force re-login.
func (s *Store) DeleteAll() {
	s.mu.Lock()
	s.sessions = make(map[string]*Session)
	gdb := s.gdb
	s.mu.Unlock()
	// Persist the revocation so a restart cannot resurrect logged-out sessions.
	if gdb != nil {
		s.persistMu.Lock()
		_ = gdb.Where("1 = 1").Delete(&db.Session{}).Error
		s.persistMu.Unlock()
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
	revoked := 0
	for digest, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, digest)
			revoked++
		}
	}
	gdb := s.gdb
	s.mu.Unlock()
	if gdb != nil {
		s.persistMu.Lock()
		_ = gdb.Where("user_id = ?", userID).Delete(&db.Session{}).Error
		s.persistMu.Unlock()
	}
	return revoked
}

// Snapshot returns detached copies of all non-expired sessions. The bearer
// token and its digest are intentionally omitted from the result.
func (s *Store) Snapshot() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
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

// Delete removes the session (logout).
func (s *Store) Delete(token string) {
	if token == "" {
		return
	}
	digest := tokenDigest(token)
	s.mu.Lock()
	delete(s.sessions, digest)
	gdb := s.gdb
	s.mu.Unlock()
	// Persist the revocation so a restart cannot resurrect the logged-out session.
	if gdb != nil {
		s.persistMu.Lock()
		_ = gdb.Where("token = ?", digest).Delete(&db.Session{}).Error
		s.persistMu.Unlock()
	}
}

// Sweep removes all expired and idle sessions. Call periodically (e.g. every hour).
func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for digest, sess := range s.sessions {
		if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > defaultIdleTimeout {
			delete(s.sessions, digest)
		}
	}
}

// TTL returns the configured session lifetime.
func (s *Store) TTL() time.Duration { return s.ttl }

// SweepLoop runs Sweep on a ticker until ctx is cancelled. When a database is
// attached it also persists the session table every sweep, so a crash loses at
// most one interval of updates instead of everything since startup.
func (s *Store) SweepLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.Sweep()
			s.mu.Lock()
			gdb := s.gdb
			s.mu.Unlock()
			if gdb != nil {
				_ = s.PersistToDB(gdb)
			}
		case <-ctx.Done():
			return
		}
	}
}

// PersistToDB saves all unexpired sessions to the database. TokenHash contains
// only SHA-256(token), never the reusable cookie value.
func (s *Store) PersistToDB(gdb *db.DB) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	valid := make([]db.Session, 0, len(s.sessions))
	now := time.Now()
	for digest, sess := range s.sessions {
		if now.Before(sess.ExpiresAt) && now.Sub(sess.LastSeenAt) <= defaultIdleTimeout {
			valid = append(valid, db.Session{
				TokenHash:      digest,
				UserID:         sess.UserID,
				OrganizationID: sess.OrganizationID,
				Username:       sess.Username,
				Role:           sess.Role,
				IPAddr:         sess.IPAddr,
				CreatedAt:      sess.CreatedAt,
				LastSeenAt:     sess.LastSeenAt,
				ExpiresAt:      sess.ExpiresAt,
			})
		}
	}
	s.mu.Unlock()
	return gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Where("1 = 1").Delete(&db.Session{}).Error; err != nil {
			return err
		}
		if len(valid) > 0 {
			return tx.CreateInBatches(valid, 100).Error
		}
		return nil
	})
}

// LoadFromDB restores unexpired session digests from the database on startup.
// Every row is re-validated against the users table: the session must belong to
// an existing, enabled user, and role/organization/username are taken from the
// live user record so a stale persisted role (e.g. admin before a demotion)
// cannot be resurrected by a restart.
func (s *Store) LoadFromDB(gdb *db.DB) {
	var dbSessions []db.Session
	now := time.Now()
	if err := gdb.Where("expires_at > ? AND last_seen_at > ?", now, now.Add(-defaultIdleTimeout)).Find(&dbSessions).Error; err != nil {
		return
	}

	userIDs := make([]uint, 0, len(dbSessions))
	for _, row := range dbSessions {
		if row.UserID != 0 {
			userIDs = append(userIDs, row.UserID)
		}
	}
	users := make(map[uint]db.User, len(userIDs))
	if len(userIDs) > 0 {
		var rows []db.User
		if err := gdb.Where("id IN ?", userIDs).Find(&rows).Error; err != nil {
			return
		}
		for _, user := range rows {
			users[user.ID] = user
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dbs := range dbSessions {
		if !validTokenDigest(dbs.TokenHash) {
			continue
		}
		// Legacy rows without an owner (user_id = 0) cannot be re-validated and
		// are dropped rather than trusted with their persisted role.
		user, ok := users[dbs.UserID]
		if dbs.UserID == 0 || !ok || user.Disabled {
			continue
		}
		s.sessions[dbs.TokenHash] = &Session{
			UserID:         user.ID,
			OrganizationID: user.OrganizationID,
			Username:       user.Username,
			Role:           user.Role,
			IPAddr:         dbs.IPAddr,
			CreatedAt:      dbs.CreatedAt,
			ExpiresAt:      dbs.ExpiresAt,
			LastSeenAt:     dbs.LastSeenAt,
		}
	}
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func validTokenDigest(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func generateToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
