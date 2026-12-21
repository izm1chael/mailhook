package auth

// OpenID Connect single sign-on.
//
// Discovery, JWKS caching and JWT signature verification are delegated to
// github.com/coreos/go-oidc/v3 (Apache-2.0), the verifier used by Kubernetes
// and many Go services. MailHook keeps the authorization-code flow with state,
// nonce and PKCE (S256), the discovery cache, and the policy layer
// (CheckAccess, MappedRole, ResolveUser). Claim checks that the library does
// not perform (azp, a 60-second clock skew, nonce) stay here.
//
// Pending authorization flows are short-lived and single-use. With a flow
// store attached (OIDCConfig.Flows, wired by main) they live in the shared
// auth_flows table so a callback can land on any replica; without one (tests,
// embedders) they stay in memory, where a restart simply makes an in-flight
// login fail and the user retries.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/db"
)

const (
	oidcDiscoveryTTL    = time.Hour
	oidcFlowTTL         = 10 * time.Minute
	oidcClockSkew       = time.Minute
	oidcMaxResponseSize = 1 << 20 // 1 MiB: discovery, JWKS and token responses
)

// Errors returned by the OIDC provider. Handlers log the detailed cause and
// show the user a generic message.
var (
	ErrOIDCNotConfigured    = errors.New("auth: OIDC is not configured")
	ErrOIDCInvalidState     = errors.New("auth: OIDC state is invalid or expired")
	ErrOIDCNonceMismatch    = errors.New("auth: OIDC nonce does not match")
	ErrOIDCEmailUnverified  = errors.New("auth: OIDC email is not verified")
	ErrOIDCDomainNotAllowed = errors.New("auth: OIDC email domain is not allowed")
	ErrOIDCGroupNotAllowed  = errors.New("auth: OIDC group is not allowed")
	ErrOIDCAutoCreateOff    = errors.New("auth: OIDC user does not exist and auto-creation is disabled")
	ErrOIDCUserDisabled     = errors.New("auth: OIDC user is disabled")
	ErrOIDCNoUsername       = errors.New("auth: OIDC identity has no usable username")
)

// oidcNoPasswordHash marks accounts provisioned by SSO. It is not a valid
// bcrypt hash, so password login always fails until an administrator sets one.
const oidcNoPasswordHash = "!oidc-no-password"

// OIDCConfig is the runtime SSO configuration. It mirrors the MAILHOOK_OIDC_*
// environment settings but is independent of app/config so the auth package
// stays testable in isolation.
type OIDCConfig struct {
	IssuerURL       string
	ClientID        string
	ClientSecret    string
	RedirectURL     string
	Scopes          []string
	DefaultRole     string
	AllowedDomains  []string
	AllowedGroups   []string
	AutoCreateUsers bool
	GroupRoleClaim  string
	RoleMap         map[string]string
	HTTPClient      *http.Client
	// Flows persists pending authorization state across replicas. Nil keeps
	// the in-memory map (tests and embedders).
	Flows *db.AuthFlowStore
}

// OIDCIdentity is the subset of verified ID-token claims MailHook acts on.
type OIDCIdentity struct {
	Subject       string
	Username      string
	Email         string
	EmailVerified bool
	DisplayName   string
	Groups        []string
	Claims        map[string]any
}

// OIDCUserResult reports the local user an SSO login resolved to.
type OIDCUserResult struct {
	User    db.User
	Created bool
}

type oidcPendingFlow struct {
	nonce    string
	verifier string
	expires  time.Time
}

// oidcFlowPayload is the encrypted auth_flows payload for an OIDC flow: the
// nonce the ID token must echo and the PKCE verifier redeemed at the token
// endpoint. Both stay server-side.
type oidcFlowPayload struct {
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
}

// oidcJWK is one JSON Web Key as published by a provider's JWKS endpoint. The
// verifier itself lives in go-oidc; the struct stays for tests that serve a
// fake JWKS.
type oidcJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// OIDCProvider performs the authorization-code flow and verifies ID tokens.
type OIDCProvider struct {
	cfg    OIDCConfig
	client *http.Client
	now    func() time.Time

	mu             sync.Mutex
	oidcProvider   *oidc.Provider
	oidcProviderAt time.Time
	pending        map[string]*oidcPendingFlow
	flows          *db.AuthFlowStore
}

// NewOIDCProvider validates cfg and returns a provider. HTTPClient is optional.
func NewOIDCProvider(cfg OIDCConfig) (*OIDCProvider, error) {
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if cfg.IssuerURL == "" {
		return nil, ErrOIDCNotConfigured
	}
	issuer, err := url.Parse(cfg.IssuerURL)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		return nil, fmt.Errorf("auth: OIDC issuer must be an absolute https URL")
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, fmt.Errorf("auth: OIDC client id and secret are required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "email", "profile"}
	}
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = db.RoleViewer
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &OIDCProvider{
		cfg:     cfg,
		client:  client,
		now:     time.Now,
		pending: make(map[string]*oidcPendingFlow),
		flows:   cfg.Flows,
	}, nil
}

// provider returns the discovered provider, fetching it when absent or stale.
// go-oidc does not cache discovery, so MailHook keeps a thin TTL cache around
// it (the provider's own JWKS key set is cached and refreshed by go-oidc).
func (p *OIDCProvider) provider(ctx context.Context) (*oidc.Provider, error) {
	p.mu.Lock()
	if p.oidcProvider != nil && p.now().Sub(p.oidcProviderAt) < oidcDiscoveryTTL {
		provider := p.oidcProvider
		p.mu.Unlock()
		return provider, nil
	}
	p.mu.Unlock()

	ctx = oidc.ClientContext(ctx, p.client)
	provider, err := oidc.NewProvider(ctx, p.cfg.IssuerURL)
	if err != nil {
		var mismatch *oidc.IssuerMismatchError
		if errors.As(err, &mismatch) && strings.TrimRight(mismatch.Discovered, "/") == p.cfg.IssuerURL {
			// MailHook historically tolerated a provider that advertises its
			// issuer with a trailing slash. Fetch discovery from the configured
			// URL but validate ID tokens against the advertised issuer.
			ctx = oidc.InsecureIssuerURLContext(ctx, mismatch.Discovered)
			provider, err = oidc.NewProvider(ctx, p.cfg.IssuerURL)
		}
		if err != nil {
			return nil, fmt.Errorf("auth: OIDC discovery failed: %w", err)
		}
	}
	p.mu.Lock()
	p.oidcProvider = provider
	p.oidcProviderAt = p.now()
	p.mu.Unlock()
	return provider, nil
}

// Begin creates a pending authorization flow and returns the IdP URL to send
// the browser to. State, nonce and the PKCE verifier stay server-side.
func (p *OIDCProvider) Begin(ctx context.Context) (string, error) {
	provider, err := p.provider(ctx)
	if err != nil {
		return "", err
	}
	authURL := provider.Endpoint().AuthURL
	if authURL == "" {
		return "", fmt.Errorf("auth: OIDC discovery has no authorization endpoint")
	}
	state, err := randomURLSafe(32)
	if err != nil {
		return "", err
	}
	nonce, err := randomURLSafe(32)
	if err != nil {
		return "", err
	}
	verifier, err := randomURLSafe(48)
	if err != nil {
		return "", err
	}
	challenge := pkceChallenge(verifier)

	now := p.now()
	if p.flows != nil {
		payload, err := json.Marshal(oidcFlowPayload{Nonce: nonce, Verifier: verifier})
		if err != nil {
			return "", err
		}
		if err := p.flows.Put(ctx, &db.AuthFlow{
			ID: state, Kind: db.AuthFlowOIDC,
			Payload:   db.EncryptedString(payload),
			ExpiresAt: now.Add(oidcFlowTTL), CreatedAt: now.UTC(),
		}); err != nil {
			return "", fmt.Errorf("auth: store OIDC flow: %w", err)
		}
	} else {
		p.mu.Lock()
		for key, flow := range p.pending {
			if now.After(flow.expires) {
				delete(p.pending, key)
			}
		}
		p.pending[state] = &oidcPendingFlow{nonce: nonce, verifier: verifier, expires: now.Add(oidcFlowTTL)}
		p.mu.Unlock()
	}

	target, err := url.Parse(authURL)
	if err != nil {
		return "", fmt.Errorf("auth: invalid OIDC authorization endpoint: %w", err)
	}
	q := target.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	target.RawQuery = q.Encode()
	return target.String(), nil
}

// Exchange redeems the authorization code and returns the verified identity.
// The pending flow is single-use: a replayed state is rejected, even when the
// replay lands on a different replica.
func (p *OIDCProvider) Exchange(ctx context.Context, code, state string) (*OIDCIdentity, error) {
	if code == "" || state == "" {
		return nil, ErrOIDCInvalidState
	}
	var nonce, verifier string
	if p.flows != nil {
		flow, err := p.flows.Consume(ctx, state, db.AuthFlowOIDC)
		if err != nil {
			if errors.Is(err, db.ErrAuthFlowNotFound) {
				return nil, ErrOIDCInvalidState
			}
			return nil, fmt.Errorf("auth: load OIDC flow: %w", err)
		}
		var payload oidcFlowPayload
		if err := json.Unmarshal([]byte(flow.Payload), &payload); err != nil {
			return nil, ErrOIDCInvalidState
		}
		nonce, verifier = payload.Nonce, payload.Verifier
	} else {
		p.mu.Lock()
		flow, ok := p.pending[state]
		delete(p.pending, state)
		p.mu.Unlock()
		if !ok || flow == nil || p.now().After(flow.expires) {
			return nil, ErrOIDCInvalidState
		}
		nonce, verifier = flow.nonce, flow.verifier
	}
	provider, err := p.provider(ctx)
	if err != nil {
		return nil, err
	}
	tokenEndpoint := provider.Endpoint().TokenURL
	if tokenEndpoint == "" {
		return nil, fmt.Errorf("auth: OIDC discovery has no token endpoint")
	}
	var metadata struct {
		TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("auth: decode OIDC provider metadata: %w", err)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.cfg.RedirectURL)
	form.Set("code_verifier", verifier)
	basicAuth := useBasicAuth(metadata.TokenEndpointAuthMethods)
	if !basicAuth {
		form.Set("client_id", p.cfg.ClientID)
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basicAuth {
		// RFC 6749 §2.3.1: form-encode the credentials before Basic encoding.
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxResponseSize))
	if err != nil {
		return nil, fmt.Errorf("auth: read OIDC token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("auth: OIDC token endpoint returned %s", resp.Status)
	}
	var token struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, fmt.Errorf("auth: decode OIDC token response: %w", err)
	}
	if token.Error != "" {
		return nil, fmt.Errorf("auth: OIDC token endpoint error: %s", token.Error)
	}
	if token.IDToken == "" {
		return nil, fmt.Errorf("auth: OIDC token response has no id_token")
	}
	return p.verifyIDToken(ctx, token.IDToken, nonce)
}

// CheckAccess enforces the optional allowed-domain and allowed-group policy.
// An unverified email never satisfies a domain restriction.
func (p *OIDCProvider) CheckAccess(identity *OIDCIdentity) error {
	if identity == nil {
		return ErrOIDCNoUsername
	}
	if len(p.cfg.AllowedDomains) > 0 {
		if !identity.EmailVerified {
			return ErrOIDCEmailUnverified
		}
		domain := emailDomain(identity.Email)
		allowed := false
		for _, want := range p.cfg.AllowedDomains {
			if strings.EqualFold(domain, want) {
				allowed = true
				break
			}
		}
		if !allowed {
			return ErrOIDCDomainNotAllowed
		}
	}
	if len(p.cfg.AllowedGroups) > 0 {
		allowed := false
		for _, want := range p.cfg.AllowedGroups {
			for _, got := range identity.Groups {
				if got == want {
					allowed = true
				}
			}
		}
		if !allowed {
			return ErrOIDCGroupNotAllowed
		}
	}
	return nil
}

// MappedRole returns the highest-privileged role mapped from the identity's
// group claim. ok is false when no group matches MAILHOOK_OIDC_ROLE_MAP.
func (p *OIDCProvider) MappedRole(identity *OIDCIdentity) (role string, ok bool) {
	if identity == nil || len(p.cfg.RoleMap) == 0 {
		return "", false
	}
	claim := p.cfg.GroupRoleClaim
	if claim == "" {
		claim = "groups"
	}
	for _, group := range claimStrings(identity.Claims, claim) {
		mapped, exists := p.cfg.RoleMap[group]
		if !exists || !db.ValidRole(mapped) {
			continue
		}
		if !ok || roleRank(mapped) > roleRank(role) {
			role, ok = mapped, true
		}
	}
	return role, ok
}

// ResolveUser finds or provisions the local user for a verified identity.
//
// Role policy: a mapped role is applied to existing non-admin users, but an
// existing administrator is never demoted by SSO (a group-claim outage must
// not lock out the last admin). Users without a mapping keep their current
// role; newly created users get the mapped role or MAILHOOK_OIDC_DEFAULT_ROLE.
func (p *OIDCProvider) ResolveUser(gdb *db.DB, organizationID uint, identity *OIDCIdentity) (*OIDCUserResult, error) {
	if gdb == nil || identity == nil {
		return nil, ErrOIDCNoUsername
	}
	username := strings.TrimSpace(identity.Username)
	if username == "" {
		return nil, ErrOIDCNoUsername
	}
	mappedRole, mapped := p.MappedRole(identity)

	var user db.User
	err := gdb.Where("organization_id = ? AND LOWER(username) = ?", organizationID, strings.ToLower(username)).
		Order("id").First(&user).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if err == nil {
		if user.Disabled {
			return nil, ErrOIDCUserDisabled
		}
		if mapped && mappedRole != user.Role {
			// Never demote an administrator automatically; promotion to admin
			// from a group mapping is allowed.
			if user.Role != db.RoleAdmin || mappedRole == db.RoleAdmin {
				if err := gdb.Write(func(tx *gorm.DB) error {
					return tx.Model(&db.User{}).Where("id = ?", user.ID).Update("role", mappedRole).Error
				}); err != nil {
					return nil, err
				}
				user.Role = mappedRole
			}
		}
		return &OIDCUserResult{User: user}, nil
	}

	if !p.cfg.AutoCreateUsers {
		return nil, ErrOIDCAutoCreateOff
	}
	if identity.Email == "" || !identity.EmailVerified {
		return nil, ErrOIDCEmailUnverified
	}
	role := p.cfg.DefaultRole
	if role == "" {
		role = db.RoleViewer
	}
	if mapped {
		role = mappedRole
	}
	user = db.User{
		OrganizationID: organizationID,
		Username:       username,
		DisplayName:    identity.DisplayName,
		PasswordHash:   oidcNoPasswordHash,
		Role:           role,
	}
	if user.DisplayName == "" {
		user.DisplayName = username
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(&user).Error }); err != nil {
		// A concurrent first login may have created the row already.
		var existing db.User
		if findErr := gdb.Where("organization_id = ? AND LOWER(username) = ?", organizationID, strings.ToLower(username)).First(&existing).Error; findErr == nil {
			if existing.Disabled {
				return nil, ErrOIDCUserDisabled
			}
			return &OIDCUserResult{User: existing}, nil
		}
		return nil, err
	}
	return &OIDCUserResult{User: user, Created: true}, nil
}

// verifyIDToken validates the JWT signature and the claims MailHook relies on.
// go-oidc verifies the signature (refreshing JWKS on kid rotation) and the
// audience; MailHook checks the issuer, azp and the time claims itself so the
// 60-second skew and trailing-slash tolerance of the original verifier remain.
func (p *OIDCProvider) verifyIDToken(ctx context.Context, raw, nonce string) (*OIDCIdentity, error) {
	provider, err := p.provider(ctx)
	if err != nil {
		return nil, err
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID:             p.cfg.ClientID,
		SupportedSigningAlgs: []string{"RS256", "ES256"},
		SkipIssuerCheck:      true, // checked below, tolerating a trailing slash
		SkipExpiryCheck:      true, // exp/iat/nbf checked below with 60s skew
	})
	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC id_token verification failed: %w", err)
	}
	var rawClaims json.RawMessage
	if err := token.Claims(&rawClaims); err != nil {
		return nil, fmt.Errorf("auth: decode OIDC id_token claims: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(rawClaims)))
	decoder.UseNumber()
	claims := map[string]any{}
	if err := decoder.Decode(&claims); err != nil {
		return nil, fmt.Errorf("auth: parse OIDC id_token claims: %w", err)
	}

	now := p.now()
	if iss := claimString(claims, "iss"); strings.TrimRight(iss, "/") != p.cfg.IssuerURL {
		return nil, fmt.Errorf("auth: OIDC id_token issuer %q does not match", iss)
	}
	audience := claimAudience(claims)
	if len(audience) > 1 {
		if azp := claimString(claims, "azp"); azp != p.cfg.ClientID {
			return nil, fmt.Errorf("auth: OIDC id_token azp %q does not match the client id", azp)
		}
	}
	exp, ok := claimInt64(claims, "exp")
	if !ok {
		return nil, fmt.Errorf("auth: OIDC id_token has no exp claim")
	}
	if now.After(time.Unix(exp, 0).Add(oidcClockSkew)) {
		return nil, fmt.Errorf("auth: OIDC id_token is expired")
	}
	if iat, ok := claimInt64(claims, "iat"); ok && now.Add(oidcClockSkew).Before(time.Unix(iat, 0)) {
		return nil, fmt.Errorf("auth: OIDC id_token was issued in the future")
	}
	if nbf, ok := claimInt64(claims, "nbf"); ok && now.Add(oidcClockSkew).Before(time.Unix(nbf, 0)) {
		return nil, fmt.Errorf("auth: OIDC id_token is not yet valid")
	}
	tokenNonce := claimString(claims, "nonce")
	if subtle.ConstantTimeCompare([]byte(tokenNonce), []byte(nonce)) != 1 {
		return nil, ErrOIDCNonceMismatch
	}
	subject := claimString(claims, "sub")
	if subject == "" {
		return nil, fmt.Errorf("auth: OIDC id_token has no sub claim")
	}

	identity := &OIDCIdentity{
		Subject:       subject,
		Email:         strings.TrimSpace(claimString(claims, "email")),
		EmailVerified: claimBool(claims, "email_verified"),
		DisplayName:   claimString(claims, "name"),
		Claims:        claims,
	}
	identity.Groups = claimStrings(claims, "groups")
	identity.Username = claimString(claims, "preferred_username")
	if identity.Username == "" {
		identity.Username = identity.Email
	}
	if identity.Username == "" {
		identity.Username = subject
	}
	return identity, nil
}

func useBasicAuth(methods []string) bool {
	for _, method := range methods {
		if method == "client_secret_basic" {
			return true
		}
	}
	return false
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomURLSafe(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func emailDomain(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:]))
}

func claimString(claims map[string]any, name string) string {
	switch v := claims[name].(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	}
	return ""
}

func claimBool(claims map[string]any, name string) bool {
	switch v := claims[name].(type) {
	case bool:
		return v
	case string:
		b, _ := strconv.ParseBool(v)
		return b
	}
	return false
}

func claimInt64(claims map[string]any, name string) (int64, bool) {
	switch v := claims[name].(type) {
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case float64:
		return int64(v), true
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func claimAudience(claims map[string]any) []string {
	switch v := claims["aud"].(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}

func claimStrings(claims map[string]any, name string) []string {
	switch v := claims[name].(type) {
	case string:
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}
