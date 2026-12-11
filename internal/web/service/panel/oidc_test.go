package panel

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

const testClientID = "xui-panel"

// fakeIssuer is an HTTPS provider whose token endpoint checks the PKCE verifier and returns idTokenClaims.
type fakeIssuer struct {
	t       *testing.T
	srv     *httptest.Server
	key     *rsa.PrivateKey
	signKey *rsa.PrivateKey
	// challenge is the S256 challenge the authorization request carried.
	challenge     string
	idTokenClaims map[string]any
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{t: t, key: key, signKey: key}
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k1", Algorithm: "RS256"}}}
	mux := http.NewServeMux()
	mux.Handle("/", keys)
	mux.HandleFunc("/token", f.token)
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	keys.SetIssuer(f.srv.URL)
	return f
}

func (f *fakeIssuer) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if r.PostForm.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	claims, _ := json.Marshal(f.idTokenClaims)
	idToken := oidctest.SignIDToken(f.signKey, "k1", "RS256", string(claims))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idToken})
}

func (f *fakeIssuer) service() *OIDCService {
	s := NewOIDCService(OIDCConfig{
		Issuer:        f.srv.URL,
		ClientID:      testClientID,
		ClientSecret:  "secret",
		RedirectURL:   "https://panel.example/base/" + OIDCCallbackPath,
		GroupsClaim:   "groups",
		AllowedGroups: []string{"vpn-admins"},
	}, f.srv.Client())
	return s
}

// start runs Start, records the PKCE challenge it sent and seeds valid claims for its nonce.
func (f *fakeIssuer) start(s *OIDCService) OIDCFlow {
	f.t.Helper()
	authURL, flow, err := s.Start(context.Background())
	if err != nil {
		f.t.Fatalf("Start: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		f.t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") != flow.State || q.Get("nonce") != flow.Nonce {
		f.t.Fatalf("authorization URL lacks PKCE S256, state or nonce: %s", authURL)
	}
	f.challenge = q.Get("code_challenge")
	f.idTokenClaims = map[string]any{
		"iss": f.srv.URL, "aud": testClientID, "sub": "max",
		"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
		"nonce": flow.Nonce, "groups": []string{"admins", "vpn-admins"},
	}
	return flow
}

func TestOIDCFinishAcceptsBoundGroupMember(t *testing.T) {
	f := newFakeIssuer(t)
	s := f.service()
	flow := f.start(s)
	sub, err := s.Finish(context.Background(), flow, flow.State, "good-code")
	if err != nil || sub != "max" {
		t.Fatalf("Finish = %q, %v; want max, nil", sub, err)
	}
}

func TestOIDCFinishRedeemsStateOnce(t *testing.T) {
	f := newFakeIssuer(t)
	s := f.service()
	flow := f.start(s)
	if _, err := s.Finish(context.Background(), flow, flow.State, "good-code"); err != nil {
		t.Fatal(err)
	}
	// The fake provider would redeem the code again, so only the panel can stop the replay.
	if sub, err := s.Finish(context.Background(), flow, flow.State, "good-code"); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("second Finish = %q, %v; want replay error", sub, err)
	}
}

func TestOIDCFinishRejects(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(f *fakeIssuer, flow *OIDCFlow, state, code *string)
		wantErr string
	}{
		{"state from another flow", func(_ *fakeIssuer, _ *OIDCFlow, state, _ *string) { *state = "forged" }, "state mismatch"},
		{"no flow in session", func(_ *fakeIssuer, flow *OIDCFlow, state, _ *string) { *flow = OIDCFlow{}; *state = "" }, "no sign-in in progress"},
		{"expired flow", func(_ *fakeIssuer, flow *OIDCFlow, _, _ *string) { flow.Expires = time.Now().Add(-time.Second).Unix() }, "took too long"},
		{"missing code", func(_ *fakeIssuer, _ *OIDCFlow, _, code *string) { *code = "" }, "no code"},
		{"wrong PKCE verifier", func(_ *fakeIssuer, flow *OIDCFlow, _, _ *string) { flow.Verifier = "other-verifier" }, "invalid_grant"},
		{"not in an allowed group", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) { f.idTokenClaims["groups"] = []string{"admins"} }, "none of the allowed groups"},
		{"no groups claim", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) { delete(f.idTokenClaims, "groups") }, "none of the allowed groups"},
		{"replayed nonce", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) { f.idTokenClaims["nonce"] = "old-nonce" }, "nonce mismatch"},
		{"token for another client", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) { f.idTokenClaims["aud"] = "other-app" }, "audience"},
		{"token from another issuer", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) { f.idTokenClaims["iss"] = "https://evil.example" }, "different provider"},
		{"expired token", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) {
			f.idTokenClaims["exp"] = time.Now().Add(-time.Minute).Unix()
		}, "expired"},
		{"foreign signing key", func(f *fakeIssuer, _ *OIDCFlow, _, _ *string) {
			other, _ := rsa.GenerateKey(rand.Reader, 2048)
			f.signKey = other
		}, "signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeIssuer(t)
			s := f.service()
			flow := f.start(s)
			state, code := flow.State, "good-code"
			tc.mutate(f, &flow, &state, &code)
			sub, err := s.Finish(context.Background(), flow, state, code)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Finish = %q, %v; want error containing %q", sub, err, tc.wantErr)
			}
		})
	}
}

func TestOIDCDiscoveryRejectsPlainHTTPEndpoints(t *testing.T) {
	f := newFakeIssuer(t)
	s := f.service()
	plain := httptest.NewServer(f.srv.Config.Handler)
	t.Cleanup(plain.Close)
	s.cfg.Issuer = plain.URL
	s.client = plain.Client()
	if _, _, err := s.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("Start over http = %v; want an https error", err)
	}
}

func TestOIDCConfigFromEnv(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte("s3cret\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	valid := map[string]string{
		"XUI_OIDC_ISSUER":             "https://auth.example/application/o/xui/",
		"XUI_OIDC_CLIENT_ID":          "xui",
		"XUI_OIDC_CLIENT_SECRET_FILE": secretFile,
		"XUI_OIDC_REDIRECT_URL":       "https://panel.example/base/login/oidc/callback",
		"XUI_OIDC_ALLOWED_GROUPS":     " vpn-admins , ops ",
	}
	cases := []struct {
		name     string
		override map[string]string
		wantErr  string
	}{
		{"valid", nil, ""},
		{"http issuer", map[string]string{"XUI_OIDC_ISSUER": "http://auth.example/"}, "XUI_OIDC_ISSUER must be an absolute https URL"},
		{"redirect elsewhere", map[string]string{"XUI_OIDC_REDIRECT_URL": "https://panel.example/base/"}, "must end with /login/oidc/callback"},
		{"no allowed groups", map[string]string{"XUI_OIDC_ALLOWED_GROUPS": " , "}, "XUI_OIDC_ALLOWED_GROUPS is required"},
		{"no secret", map[string]string{"XUI_OIDC_CLIENT_SECRET_FILE": ""}, "XUI_OIDC_CLIENT_ID and XUI_OIDC_CLIENT_SECRET_FILE are required"},
		{"unreadable secret", map[string]string{"XUI_OIDC_CLIENT_SECRET_FILE": secretFile + ".missing"}, "read XUI_OIDC_CLIENT_SECRET_FILE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range valid {
				t.Setenv(k, v)
			}
			for k, v := range tc.override {
				t.Setenv(k, v)
			}
			cfg, err := OIDCConfigFromEnv()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v; want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ClientSecret != "s3cret" || cfg.GroupsClaim != "groups" || strings.Join(cfg.AllowedGroups, "|") != "vpn-admins|ops" {
				t.Fatalf("cfg = %+v", cfg)
			}
		})
	}
	t.Run("unset issuer leaves OIDC off", func(t *testing.T) {
		t.Setenv("XUI_OIDC_ISSUER", "")
		if cfg, err := OIDCConfigFromEnv(); cfg != nil || err != nil {
			t.Fatalf("got %+v, %v; want nil, nil", cfg, err)
		}
	})
}
