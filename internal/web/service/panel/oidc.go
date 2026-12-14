package panel

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
)

// OIDCCallbackPath is the panel route the provider redirects back to, below the base path.
const OIDCCallbackPath = "login/oidc/callback"

const oidcFlowTTL = 10 * time.Minute

// OIDCConfig is read from XUI_OIDC_* variables; OIDC stays off while XUI_OIDC_ISSUER is empty.
type OIDCConfig struct {
	Issuer            string
	ClientID          string
	ClientSecret      string
	RedirectURL       string
	GroupsClaim       string
	AllowedGroups     []string
	HidePasswordLogin bool
}

// OIDCConfigFromEnv returns nil without an error when OIDC is not configured.
func OIDCConfigFromEnv() (*OIDCConfig, error) {
	issuer := strings.TrimSpace(os.Getenv("XUI_OIDC_ISSUER"))
	if issuer == "" {
		return nil, nil
	}
	cfg := &OIDCConfig{
		Issuer:            issuer,
		ClientID:          strings.TrimSpace(os.Getenv("XUI_OIDC_CLIENT_ID")),
		RedirectURL:       strings.TrimSpace(os.Getenv("XUI_OIDC_REDIRECT_URL")),
		GroupsClaim:       strings.TrimSpace(os.Getenv("XUI_OIDC_GROUPS_CLAIM")),
		HidePasswordLogin: os.Getenv("XUI_OIDC_HIDE_PASSWORD_LOGIN") == "true",
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	for _, g := range strings.Split(os.Getenv("XUI_OIDC_ALLOWED_GROUPS"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			cfg.AllowedGroups = append(cfg.AllowedGroups, g)
		}
	}
	if path := strings.TrimSpace(os.Getenv("XUI_OIDC_CLIENT_SECRET_FILE")); path != "" {
		secret, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("oidc: read XUI_OIDC_CLIENT_SECRET_FILE: %w", err)
		}
		cfg.ClientSecret = strings.TrimSpace(string(secret))
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *OIDCConfig) validate() error {
	if err := requireHTTPS("XUI_OIDC_ISSUER", c.Issuer); err != nil {
		return err
	}
	if err := requireHTTPS("XUI_OIDC_REDIRECT_URL", c.RedirectURL); err != nil {
		return err
	}
	if !strings.HasSuffix(c.RedirectURL, "/"+OIDCCallbackPath) {
		return fmt.Errorf("oidc: XUI_OIDC_REDIRECT_URL must end with /%s", OIDCCallbackPath)
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("oidc: XUI_OIDC_CLIENT_ID and XUI_OIDC_CLIENT_SECRET_FILE are required")
	}
	// A valid identity alone must not open the panel: the provider may serve other users too.
	if len(c.AllowedGroups) == 0 {
		return errors.New("oidc: XUI_OIDC_ALLOWED_GROUPS is required")
	}
	return nil
}

func requireHTTPS(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("oidc: %s must be an absolute https URL", name)
	}
	return nil
}

// OIDCFlow is the per-login secret the browser session carries from start to callback.
type OIDCFlow struct {
	State    string
	Nonce    string
	Verifier string
	Expires  int64
}

// OIDCService runs the authorization-code flow with PKCE against one provider.
type OIDCService struct {
	cfg    OIDCConfig
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	provider  *oidc.Provider
	discovery singleflight.Group
	// usedStates maps each redeemed state to its expiry: the session cookie alone cannot forget a flow.
	usedStates map[string]int64
}

// NewOIDCService uses client for discovery, JWKS and the token exchange; give it a timeout.
func NewOIDCService(cfg OIDCConfig, client *http.Client) *OIDCService {
	return &OIDCService{cfg: cfg, client: client, now: time.Now, usedStates: map[string]int64{}}
}

func (s *OIDCService) HidePasswordLogin() bool { return s.cfg.HidePasswordLogin }

// discover caches the provider after the first successful discovery and retries after failures.
func (s *OIDCService) discover(ctx context.Context) (*oidc.Provider, error) {
	s.mu.Lock()
	p := s.provider
	s.mu.Unlock()
	if p != nil {
		return p, nil
	}
	result := s.discovery.DoChan("provider", func() (any, error) {
		s.mu.Lock()
		p := s.provider
		s.mu.Unlock()
		if p != nil {
			return p, nil
		}
		timeout := 10 * time.Second
		if s.client != nil && s.client.Timeout > 0 {
			timeout = s.client.Timeout
		}
		// One canceled browser must not cancel discovery for other waiters.
		discoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		p, err := s.discoverProvider(discoveryCtx)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.provider = p
		s.mu.Unlock()
		return p, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*oidc.Provider), nil
	}
}

func (s *OIDCService) discoverProvider(ctx context.Context) (*oidc.Provider, error) {
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, s.client), s.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := p.Claims(&meta); err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	for _, endpoint := range []string{p.Endpoint().AuthURL, p.Endpoint().TokenURL, meta.JWKS} {
		if err := requireHTTPS("provider endpoint", endpoint); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (s *OIDCService) oauth2Config(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     s.cfg.ClientID,
		ClientSecret: s.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  s.cfg.RedirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}
}

// Start returns the provider URL to redirect to and the flow the caller must keep in the session.
func (s *OIDCService) Start(ctx context.Context) (string, OIDCFlow, error) {
	p, err := s.discover(ctx)
	if err != nil {
		return "", OIDCFlow{}, err
	}
	flow := OIDCFlow{
		State:    oauth2.GenerateVerifier(),
		Nonce:    oauth2.GenerateVerifier(),
		Verifier: oauth2.GenerateVerifier(),
		Expires:  s.now().Add(oidcFlowTTL).Unix(),
	}
	authURL := s.oauth2Config(p).AuthCodeURL(flow.State, oidc.Nonce(flow.Nonce), oauth2.S256ChallengeOption(flow.Verifier))
	return authURL, flow, nil
}

// ValidateFlow checks that the callback belongs to the current session.
func (s *OIDCService) ValidateFlow(flow OIDCFlow, state string) error {
	if flow.State == "" || flow.Nonce == "" || flow.Verifier == "" {
		return errors.New("oidc: no sign-in in progress in this session")
	}
	if !constantTimeEqual(state, flow.State) {
		return errors.New("oidc: state mismatch")
	}
	if s.now().Unix() > flow.Expires {
		return errors.New("oidc: sign-in took too long")
	}
	return nil
}

// Finish redeems the code and returns the ID token subject once the token and the group check pass.
func (s *OIDCService) Finish(ctx context.Context, flow OIDCFlow, state, code string) (string, error) {
	if err := s.ValidateFlow(flow, state); err != nil {
		return "", err
	}
	if code == "" {
		return "", errors.New("oidc: provider returned no code")
	}
	if !s.redeemState(flow) {
		return "", errors.New("oidc: callback replayed")
	}
	p, err := s.discover(ctx)
	if err != nil {
		return "", err
	}
	token, err := s.oauth2Config(p).Exchange(context.WithValue(ctx, oauth2.HTTPClient, s.client), code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		return "", fmt.Errorf("oidc: code exchange: %w", err)
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	if rawIDToken == "" {
		return "", errors.New("oidc: token response has no id_token")
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: s.cfg.ClientID, Now: s.now}).Verify(ctx, rawIDToken)
	if err != nil {
		return "", fmt.Errorf("oidc: id_token: %w", err)
	}
	if !constantTimeEqual(idToken.Nonce, flow.Nonce) {
		return "", errors.New("oidc: nonce mismatch")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("oidc: id_token claims: %w", err)
	}
	if !s.inAllowedGroup(claims[s.cfg.GroupsClaim]) {
		return "", fmt.Errorf("oidc: subject %q is in none of the allowed groups", idToken.Subject)
	}
	return idToken.Subject, nil
}

func (s *OIDCService) redeemState(flow OIDCFlow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Unix()
	for state, expires := range s.usedStates {
		if now > expires {
			delete(s.usedStates, state)
		}
	}
	if _, used := s.usedStates[flow.State]; used {
		return false
	}
	s.usedStates[flow.State] = flow.Expires
	return true
}

func (s *OIDCService) inAllowedGroup(claim any) bool {
	var groups []string
	switch v := claim.(type) {
	case string:
		groups = []string{v}
	case []any:
		for _, g := range v {
			if name, ok := g.(string); ok {
				groups = append(groups, name)
			}
		}
	}
	return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(s.cfg.AllowedGroups, g) })
}

func constantTimeEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
