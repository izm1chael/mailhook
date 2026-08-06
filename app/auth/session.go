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

// Session represents an authenticated web session. The bearer token itself is
// never retained after Create returns; sessions are indexed by SHA-256(token).
type Session struct {
	Username   string
	IPAddr     string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
}

// Store manages in-memory sessions with optional DB persistence across restarts.
// Both the in-memory index and database contain only token digests, so a leaked
// database or process dump does not disclose reusable bearer tokens.
type Store struct {
	mu       sync.Mutex
	sessions map[string]*Session // keyed by lowercase hex SHA-256 token digest
	ttl      time.Duration
}

const defaultIdleTimeout = 4 * time.Hour

// NewStore creates a session store with the given session lifetime.
func NewStore(ttl time.Duration) *Store {
	return &Store{
		sessions: make(map[string]*Session),
		ttl:      ttl,
	}
}

// Create generates a new session for username from the given IP address.
// It returns the raw token exactly once for placement in the secure cookie.
func (s *Store) Create(username, ip string) string {
	token := generateToken()
	digest := tokenDigest(token)
	now := time.Now()
	sess := &Session{
		Username:   username,
		IPAddr:     ip,
		CreatedAt:  now,
		ExpiresAt:  now.Add(s.ttl),
		LastSeenAt: now,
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
	s.mu.Unlock()
}

// Delete removes the session (logout).
func (s *Store) Delete(token string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, tokenDigest(token))
	s.mu.Unlock()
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

// SweepLoop runs Sweep on a ticker until ctx is cancelled.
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

// PersistToDB saves all unexpired sessions to the database. TokenHash contains
// only SHA-256(token), never the reusable cookie value.
func (s *Store) PersistToDB(gdb *db.DB) error {
	s.mu.Lock()
	valid := make([]db.Session, 0, len(s.sessions))
	now := time.Now()
	for digest, sess := range s.sessions {
		if now.Before(sess.ExpiresAt) && now.Sub(sess.LastSeenAt) <= defaultIdleTimeout {
			valid = append(valid, db.Session{
				TokenHash:  digest,
				Username:   sess.Username,
				IPAddr:     sess.IPAddr,
				CreatedAt:  sess.CreatedAt,
				LastSeenAt: sess.LastSeenAt,
				ExpiresAt:  sess.ExpiresAt,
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
func (s *Store) LoadFromDB(gdb *db.DB) {
	var dbSessions []db.Session
	now := time.Now()
	if err := gdb.Where("expires_at > ? AND last_seen_at > ?", now, now.Add(-defaultIdleTimeout)).Find(&dbSessions).Error; err != nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dbs := range dbSessions {
		if !validTokenDigest(dbs.TokenHash) {
			continue
		}
		s.sessions[dbs.TokenHash] = &Session{
			Username:   dbs.Username,
			IPAddr:     dbs.IPAddr,
			CreatedAt:  dbs.CreatedAt,
			ExpiresAt:  dbs.ExpiresAt,
			LastSeenAt: dbs.LastSeenAt,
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
