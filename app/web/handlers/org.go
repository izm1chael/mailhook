package handlers

import (
	"net/http"

	"github.com/izm1chael/mailhook/auth"
)

// requestOrgID returns the authenticated caller's organization. Requests
// without a session (unit tests, legacy single-org call paths) scope to
// organization 0, which is the chain the pre-enterprise rows live in.
func requestOrgID(r *http.Request) uint {
	if sess := auth.SessionFromContext(r); sess != nil {
		return sess.OrganizationID
	}
	return 0
}
