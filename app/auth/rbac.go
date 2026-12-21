package auth

import (
	"net/http"
	"slices"

	"github.com/izm1chael/mailhook/db"
)

// RequireRole enforces operator authorization after Require has populated the
// session context. API callers receive JSON-like 403 text while page requests
// receive a conventional forbidden response.
func (m *Middleware) RequireRole(roles ...string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return m.Require(func(w http.ResponseWriter, r *http.Request) {
			sess := SessionFromContext(r)
			if sess == nil || !slices.Contains(roles, sess.Role) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next(w, r)
		})
	}
}

func CanAdmin(sess *Session) bool { return sess != nil && sess.Role == db.RoleAdmin }
func CanActionMessages(sess *Session) bool {
	return sess != nil && (sess.Role == db.RoleAdmin || sess.Role == db.RoleAnalyst)
}
func CanViewAudit(sess *Session) bool {
	return sess != nil && (sess.Role == db.RoleAdmin || sess.Role == db.RoleAnalyst || sess.Role == db.RoleAuditor)
}
