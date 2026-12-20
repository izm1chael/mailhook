package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

// fakeOIDC is an in-process OpenID Provider backed by a real TLS server. ID
// tokens are signed with real RSA/ECDSA keys and verified cryptographically by
// the provider under test.
type fakeOIDC struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	discoveryHits int
	issuerSuffix  string
	nonce         string
	challenge     string
	rsaKey        *rsa.PrivateKey
	rsaKid        string
	ecKey         *ecdsa.PrivateKey
	ecKid         string
	jwksKeys      []oidcJWK
	claims        map[string]any
	tokenError    string
	requirePKCE   bool
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	f := &fakeOIDC{t: t, rsaKey: rsaKey, rsaKid: "rsa-1", ecKey: ecKey, ecKid: "ec-1", requirePKCE: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.discoveryHits++
		issuer := f.server.URL + f.issuerSuffix
		base := f.server.URL
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 issuer,
			"authorization_endpoint": base + "/authorize",
			"token_endpoint":         base + "/token",
			"jwks_uri":               base + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		keys := append([]oidcJWK(nil), f.jwksKeys...)
		rsaKey, rsaKid := f.rsaKey, f.rsaKid
		ecKey, ecKid := f.ecKey, f.ecKid
		f.mu.Unlock()
		if keys == nil {
			keys = []oidcJWK{rsaJWK(rsaKid, &rsaKey.PublicKey), ecJWK(ecKid, &ecKey.PublicKey)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		nonce, challenge := f.nonce, f.challenge
		issuerSuffix := f.issuerSuffix
		claims := map[string]any{}
		for k, v := range f.claims {
			claims[k] = v
		}
		tokenError := f.tokenError
		requirePKCE := f.requirePKCE
		rsaKey, rsaKid := f.rsaKey, f.rsaKid
		f.mu.Unlock()

		if tokenError != "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": tokenError})
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "good-code" {
			http.Error(w, "invalid grant", http.StatusBadRequest)
			return
		}
		verifier := r.Form.Get("code_verifier")
		if requirePKCE {
			sum := sha256.Sum256([]byte(verifier))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
		}
		base := map[string]any{
			"iss":                f.server.URL + issuerSuffix,
			"aud":                "client-1",
			"sub":                "subject-1",
			"exp":                time.Now().Add(time.Hour).Unix(),
			"iat":                time.Now().Unix(),
			"nonce":              nonce,
			"email":              "alice@example.com",
			"email_verified":     true,
			"preferred_username": "alice",
			"name":               "Alice Example",
			"groups":             []string{"sso-users"},
		}
		for k, v := range claims {
			if v == nil {
				delete(base, k)
				continue
			}
			base[k] = v
		}
		// The EC key exists so JWKS always carries an EC entry; RSA is the
		// default signer unless the test overrides the alg.
		idToken := signRS256(t, rsaKey, rsaKid, base)
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": idToken, "token_type": "Bearer"})
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeOIDC) provider(t *testing.T, mutate func(*OIDCConfig)) *OIDCProvider {
	t.Helper()
	cfg := OIDCConfig{
		IssuerURL:       f.server.URL,
		ClientID:        "client-1",
		ClientSecret:    "secret",
		RedirectURL:     "https://app.example.com/auth/oidc/callback",
		Scopes:          []string{"openid", "email", "profile"},
		DefaultRole:     db.RoleViewer,
		AutoCreateUsers: true,
		HTTPClient:      f.server.Client(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	provider, err := NewOIDCProvider(cfg)
	if err != nil {
		t.Fatalf("NewOIDCProvider: %v", err)
	}
	return provider
}

// begin runs Begin and records the nonce/challenge the IdP will check.
func (f *fakeOIDC) begin(t *testing.T, provider *OIDCProvider) (state string) {
	t.Helper()
	raw, err := provider.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse authorization URL: %v", err)
	}
	q := parsed.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("authorization URL lacks PKCE S256: %s", raw)
	}
	if q.Get("response_type") != "code" || q.Get("client_id") != "client-1" {
		t.Fatalf("authorization URL lacks code flow parameters: %s", raw)
	}
	f.mu.Lock()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	f.mu.Unlock()
	return q.Get("state")
}

func (f *fakeOIDC) exchange(t *testing.T, provider *OIDCProvider, state string) (*OIDCIdentity, error) {
	t.Helper()
	return provider.Exchange(context.Background(), "good-code", state)
}

func TestOIDCLoginSuccess(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, nil)
	state := f.begin(t, provider)

	identity, err := f.exchange(t, provider, state)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if identity.Subject != "subject-1" || identity.Email != "alice@example.com" || !identity.EmailVerified {
		t.Fatalf("identity = %+v", identity)
	}
	if identity.Username != "alice" || identity.DisplayName != "Alice Example" {
		t.Errorf("username/display = %q/%q", identity.Username, identity.DisplayName)
	}
	if len(identity.Groups) != 1 || identity.Groups[0] != "sso-users" {
		t.Errorf("groups = %v", identity.Groups)
	}
	// The pending flow is single use.
	if _, err := f.exchange(t, provider, state); !errors.Is(err, ErrOIDCInvalidState) {
		t.Errorf("replayed state error = %v, want ErrOIDCInvalidState", err)
	}
}

func TestOIDCDiscoveryIsCached(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, nil)
	f.begin(t, provider)
	f.begin(t, provider)
	f.mu.Lock()
	hits := f.discoveryHits
	f.mu.Unlock()
	if hits != 1 {
		t.Errorf("discovery requests = %d, want 1 (cached)", hits)
	}
}

func TestOIDCIssuerTrailingSlashTolerated(t *testing.T) {
	// Some providers advertise "https://issuer/" while the configured URL has
	// no trailing slash. Discovery must still succeed and the token issuer is
	// compared after trimming the slash.
	f := newFakeOIDC(t)
	f.issuerSuffix = "/"
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err != nil {
		t.Fatalf("provider with a trailing-slash issuer was rejected: %v", err)
	}
}

func TestOIDCBadState(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, nil)
	f.begin(t, provider)
	if _, err := f.exchange(t, provider, "not-the-state"); !errors.Is(err, ErrOIDCInvalidState) {
		t.Fatalf("err = %v, want ErrOIDCInvalidState", err)
	}
}

func TestOIDCBadNonce(t *testing.T) {
	f := newFakeOIDC(t)
	f.claims = map[string]any{"nonce": "attacker-nonce"}
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); !errors.Is(err, ErrOIDCNonceMismatch) {
		t.Fatalf("err = %v, want ErrOIDCNonceMismatch", err)
	}
}

func TestOIDCExpiredToken(t *testing.T) {
	f := newFakeOIDC(t)
	f.claims = map[string]any{"exp": time.Now().Add(-10 * time.Minute).Unix()}
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err == nil {
		t.Fatal("expired id_token was accepted")
	}
}

func TestOIDCClockSkewAllowsJustExpiredToken(t *testing.T) {
	f := newFakeOIDC(t)
	f.claims = map[string]any{"exp": time.Now().Add(-10 * time.Second).Unix()}
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err != nil {
		t.Fatalf("token within the clock-skew window was rejected: %v", err)
	}
}

func TestOIDCWrongAudience(t *testing.T) {
	f := newFakeOIDC(t)
	f.claims = map[string]any{"aud": "another-client"}
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err == nil {
		t.Fatal("id_token for another audience was accepted")
	}
}

func TestOIDCMultipleAudienceRequiresAZP(t *testing.T) {
	f := newFakeOIDC(t)
	f.claims = map[string]any{"aud": []string{"client-1", "another-client"}}
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err == nil {
		t.Fatal("id_token with multiple audiences and no azp was accepted")
	}
	f2 := newFakeOIDC(t)
	f2.claims = map[string]any{"aud": []string{"client-1", "another-client"}, "azp": "client-1"}
	provider2 := f2.provider(t, nil)
	state2 := f2.begin(t, provider2)
	if _, err := f2.exchange(t, provider2, state2); err != nil {
		t.Fatalf("id_token with azp was rejected: %v", err)
	}
}

func TestOIDCWrongIssuer(t *testing.T) {
	f := newFakeOIDC(t)
	f.claims = map[string]any{"iss": "https://evil.example"}
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err == nil {
		t.Fatal("id_token from another issuer was accepted")
	}
}

func TestOIDCRejectsTamperedSignature(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	// Corrupt the cached JWKS so the real signature cannot verify.
	f.mu.Lock()
	wrong, err := rsa.GenerateKey(rand.Reader, 2048)
	f.jwksKeys = []oidcJWK{rsaJWK(f.rsaKid, &wrong.PublicKey)}
	f.mu.Unlock()
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	if _, err := f.exchange(t, provider, state); err == nil {
		t.Fatal("id_token signed by an unknown key was accepted")
	}
}

func TestOIDCJWKSKidRotation(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err != nil {
		t.Fatalf("first login: %v", err)
	}

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rotate key: %v", err)
	}
	// The JWKS endpoint must now publish the new key while the provider still
	// has the old set cached; serving only rsa-2 forces the refresh-on-unknown-kid
	// path.
	f.mu.Lock()
	f.rsaKey = rotated
	f.rsaKid = "rsa-2"
	f.jwksKeys = []oidcJWK{rsaJWK("rsa-2", &rotated.PublicKey)}
	f.mu.Unlock()

	state = f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err != nil {
		t.Fatalf("login after kid rotation: %v", err)
	}
}

func TestOIDCES256Token(t *testing.T) {
	f := newFakeOIDC(t)
	// Replace the token signer with ES256 by pointing the RSA signer at a
	// wrapper: simplest is a dedicated provider test that verifies an ES256 JWT
	// directly through the JWKS path.
	provider := f.provider(t, nil)
	claims := map[string]any{
		"iss": f.server.URL, "aud": "client-1", "sub": "ec-subject",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": "n",
	}
	raw := signES256(t, f.ecKey, f.ecKid, claims)
	if _, err := provider.verifyIDToken(context.Background(), raw, "n"); err != nil {
		t.Fatalf("ES256 id_token rejected: %v", err)
	}
}

func TestOIDCRejectsNoneAlgorithm(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, nil)
	claims := map[string]any{"iss": f.server.URL, "aud": "client-1", "sub": "x", "exp": time.Now().Add(time.Hour).Unix(), "nonce": "n"}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, _ := json.Marshal(claims)
	raw := header + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
	if _, err := provider.verifyIDToken(context.Background(), raw, "n"); err == nil {
		t.Fatal("unsigned id_token with alg=none was accepted")
	}
}

func TestOIDCCheckAccess(t *testing.T) {
	f := newFakeOIDC(t)
	identity := &OIDCIdentity{Email: "alice@example.com", EmailVerified: true, Groups: []string{"sso-users"}}
	provider := f.provider(t, func(cfg *OIDCConfig) {
		cfg.AllowedDomains = []string{"example.com"}
		cfg.AllowedGroups = []string{"sso-users"}
	})
	if err := provider.CheckAccess(identity); err != nil {
		t.Fatalf("allowed identity rejected: %v", err)
	}
	unverified := *identity
	unverified.EmailVerified = false
	if err := provider.CheckAccess(&unverified); !errors.Is(err, ErrOIDCEmailUnverified) {
		t.Errorf("unverified email error = %v, want ErrOIDCEmailUnverified", err)
	}
	wrongDomain := *identity
	wrongDomain.Email = "alice@evil.example"
	if err := provider.CheckAccess(&wrongDomain); !errors.Is(err, ErrOIDCDomainNotAllowed) {
		t.Errorf("wrong domain error = %v, want ErrOIDCDomainNotAllowed", err)
	}
	wrongGroup := *identity
	wrongGroup.Groups = []string{"other"}
	if err := provider.CheckAccess(&wrongGroup); !errors.Is(err, ErrOIDCGroupNotAllowed) {
		t.Errorf("wrong group error = %v, want ErrOIDCGroupNotAllowed", err)
	}
}

func TestOIDCResolveUserAutoCreateDisabled(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newAuthTestDB(t)
	provider := f.provider(t, func(cfg *OIDCConfig) { cfg.AutoCreateUsers = false })
	identity := &OIDCIdentity{Username: "alice", Email: "alice@example.com", EmailVerified: true}
	if _, err := provider.ResolveUser(gdb, 1, identity); !errors.Is(err, ErrOIDCAutoCreateOff) {
		t.Fatalf("err = %v, want ErrOIDCAutoCreateOff", err)
	}
}

func TestOIDCResolveUserRequiresVerifiedEmailToCreate(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newAuthTestDB(t)
	provider := f.provider(t, nil)
	identity := &OIDCIdentity{Username: "alice", Email: "alice@example.com", EmailVerified: false}
	if _, err := provider.ResolveUser(gdb, 1, identity); !errors.Is(err, ErrOIDCEmailUnverified) {
		t.Fatalf("err = %v, want ErrOIDCEmailUnverified", err)
	}
}

func TestOIDCResolveUserCreatesAndMapsRole(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newAuthTestDB(t)
	provider := f.provider(t, func(cfg *OIDCConfig) {
		cfg.DefaultRole = db.RoleViewer
		cfg.RoleMap = map[string]string{"sso-admins": db.RoleAdmin, "sso-users": db.RoleAnalyst}
	})
	identity := &OIDCIdentity{
		Username: "alice", Email: "alice@example.com", EmailVerified: true,
		Groups: []string{"sso-users"}, Claims: map[string]any{"groups": []any{"sso-users"}},
	}
	result, err := provider.ResolveUser(gdb, 1, identity)
	if err != nil {
		t.Fatalf("ResolveUser: %v", err)
	}
	if !result.Created || result.User.Role != db.RoleAnalyst {
		t.Fatalf("result = %+v, want created analyst", result)
	}
	if result.User.PasswordHash == "" || result.User.PasswordHash[:1] != "!" {
		t.Errorf("SSO user password hash = %q, want a non-bcrypt sentinel", result.User.PasswordHash)
	}

	// A mapped admin group promotes the same user on the next login.
	identity.Groups = []string{"sso-admins"}
	identity.Claims = map[string]any{"groups": []any{"sso-admins"}}
	result, err = provider.ResolveUser(gdb, 1, identity)
	if err != nil {
		t.Fatalf("ResolveUser (promote): %v", err)
	}
	if result.Created || result.User.Role != db.RoleAdmin {
		t.Fatalf("result = %+v, want existing admin", result)
	}
}

func TestOIDCNeverDemotesAdmin(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newAuthTestDB(t)
	admin := db.User{OrganizationID: 1, Username: "alice", PasswordHash: "hash", Role: db.RoleAdmin}
	if err := gdb.Create(&admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	provider := f.provider(t, func(cfg *OIDCConfig) {
		cfg.RoleMap = map[string]string{"sso-users": db.RoleViewer}
	})
	identity := &OIDCIdentity{
		Username: "alice", Email: "alice@example.com", EmailVerified: true,
		Claims: map[string]any{"groups": []any{"sso-users"}},
	}
	result, err := provider.ResolveUser(gdb, 1, identity)
	if err != nil {
		t.Fatalf("ResolveUser: %v", err)
	}
	if result.User.Role != db.RoleAdmin {
		t.Errorf("admin was demoted to %q by SSO", result.User.Role)
	}
}

func TestOIDCResolveUserMatchesExistingCaseInsensitively(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newAuthTestDB(t)
	existing := db.User{OrganizationID: 1, Username: "Alice", PasswordHash: "hash", Role: db.RoleViewer}
	if err := gdb.Create(&existing).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	provider := f.provider(t, nil)
	identity := &OIDCIdentity{Username: "alice", Email: "alice@example.com", EmailVerified: true}
	result, err := provider.ResolveUser(gdb, 1, identity)
	if err != nil {
		t.Fatalf("ResolveUser: %v", err)
	}
	if result.Created || result.User.ID != existing.ID {
		t.Fatalf("result = %+v, want existing user %d", result, existing.ID)
	}
}

func TestOIDCMappedRolePicksHighest(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, func(cfg *OIDCConfig) {
		cfg.RoleMap = map[string]string{"a": db.RoleViewer, "b": db.RoleAdmin, "c": db.RoleAnalyst}
	})
	identity := &OIDCIdentity{Claims: map[string]any{"groups": []any{"a", "c", "b"}}}
	role, ok := provider.MappedRole(identity)
	if !ok || role != db.RoleAdmin {
		t.Fatalf("MappedRole = %q, %v, want admin", role, ok)
	}
}

func TestOIDCMappedRoleCustomClaim(t *testing.T) {
	f := newFakeOIDC(t)
	provider := f.provider(t, func(cfg *OIDCConfig) {
		cfg.GroupRoleClaim = "roles"
		cfg.RoleMap = map[string]string{"mailhook-admin": db.RoleAdmin}
	})
	identity := &OIDCIdentity{Claims: map[string]any{"roles": []any{"mailhook-admin"}}}
	if role, ok := provider.MappedRole(identity); !ok || role != db.RoleAdmin {
		t.Fatalf("MappedRole = %q, %v", role, ok)
	}
}

func TestOIDCTokenEndpointError(t *testing.T) {
	f := newFakeOIDC(t)
	f.tokenError = "invalid_grant"
	provider := f.provider(t, nil)
	state := f.begin(t, provider)
	if _, err := f.exchange(t, provider, state); err == nil {
		t.Fatal("token endpoint error was ignored")
	}
}

// newAuthTestDB opens a migrated SQLite database in a temp directory.
func newAuthTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "auth-test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := gdb.DB.DB()
		_ = sqlDB.Close()
	})
	return gdb
}

func b64url(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func rsaJWK(kid string, pub *rsa.PublicKey) oidcJWK {
	return oidcJWK{
		Kty: "RSA", Kid: kid, Use: "sig", Alg: "RS256",
		N: b64url(pub.N.Bytes()),
		E: b64url(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(kid string, pub *ecdsa.PublicKey) oidcJWK {
	return oidcJWK{
		Kty: "EC", Kid: kid, Use: "sig", Alg: "ES256", Crv: "P-256",
		X: b64url(pub.X.FillBytes(make([]byte, 32))),
		Y: b64url(pub.Y.FillBytes(make([]byte, 32))),
	}
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := b64url(header) + "." + b64url(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return input + "." + b64url(sig)
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := b64url(header) + "." + b64url(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + b64url(sig)
}
