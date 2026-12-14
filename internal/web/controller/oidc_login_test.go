package controller

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service/panel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"
)

// oidcLoginRig is the panel router plus an HTTPS provider that issues one ID token per verified code.
type oidcLoginRig struct {
	t       *testing.T
	engine  *gin.Engine
	ctrl    *IndexController
	cookies []*http.Cookie
	// nonce and challenge are what the last authorization redirect carried.
	nonce, challenge string
}

func newOIDCLoginRig(t *testing.T) *oidcLoginRig {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	defaultLoginLimiter = newLoginLimiter(loginLimitMaxFailures, loginLimitWindow, loginLimitCooldown)

	r := &oidcLoginRig{t: t}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k1", Algorithm: "RS256"}}}
	mux := http.NewServeMux()
	mux.Handle("/", keys)
	var issuer string
	mux.HandleFunc("/token", func(w http.ResponseWriter, req *http.Request) {
		_ = req.ParseForm()
		sum := sha256.Sum256([]byte(req.PostForm.Get("code_verifier")))
		if req.PostForm.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != r.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		claims, _ := json.Marshal(map[string]any{
			"iss": issuer, "aud": "xui", "sub": "max", "nonce": r.nonce,
			"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "groups": []string{"vpn-admins"},
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": oidctest.SignIDToken(key, "k1", "RS256", string(claims))})
	})
	idp := httptest.NewTLSServer(mux)
	t.Cleanup(idp.Close)
	issuer = idp.URL
	keys.SetIssuer(issuer)

	r.ctrl = &IndexController{oidc: panel.NewOIDCService(panel.OIDCConfig{
		Issuer: issuer, ClientID: "xui", ClientSecret: "secret",
		RedirectURL:   "https://panel.example/" + panel.OIDCCallbackPath,
		GroupsClaim:   "groups",
		AllowedGroups: []string{"vpn-admins"},
	}, idp.Client())}
	r.engine = gin.New()
	r.engine.Use(sessions.Sessions("3x-ui", cookie.NewStore([]byte("oidc-login-test-secret"))))
	r.engine.Use(func(c *gin.Context) { c.Set("base_path", "/") })
	r.ctrl.initRouter(r.engine.Group("/"))
	r.engine.GET("/whoami", func(c *gin.Context) {
		if u := session.GetLoginUser(c); u != nil {
			c.String(http.StatusOK, u.Username)
			return
		}
		c.Status(http.StatusUnauthorized)
	})
	return r
}

func (r *oidcLoginRig) get(target string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, c := range r.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	r.engine.ServeHTTP(w, req)
	// Like a browser, keep only the last Set-Cookie of a name.
	for _, set := range w.Result().Cookies() {
		r.cookies = append(slices.DeleteFunc(slices.Clone(r.cookies), func(c *http.Cookie) bool { return c.Name == set.Name }), set)
	}
	return w
}

// start follows /login/oidc and returns the state of the authorization redirect.
func (r *oidcLoginRig) start() string {
	r.t.Helper()
	w := r.get("/login/oidc")
	loc, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || err != nil || loc.Query().Get("state") == "" {
		r.t.Fatalf("start = %d %q; want a redirect to the provider", w.Code, w.Header().Get("Location"))
	}
	r.nonce, r.challenge = loc.Query().Get("nonce"), loc.Query().Get("code_challenge")
	return loc.Query().Get("state")
}

func TestOIDCLoginCreatesPanelSessionOnce(t *testing.T) {
	r := newOIDCLoginRig(t)
	callback := "/" + panel.OIDCCallbackPath + "?code=good-code&state=" + url.QueryEscape(r.start())
	preLogin := r.cookies

	if w := r.get(callback); w.Code != http.StatusFound || w.Header().Get("Location") != "/panel/" {
		t.Fatalf("callback = %d %q; want 302 /panel/", w.Code, w.Header().Get("Location"))
	}
	first, _ := r.ctrl.userService.GetFirstUser()
	if w := r.get("/whoami"); w.Code != http.StatusOK || w.Body.String() != first.Username {
		t.Fatalf("whoami = %d %q; want the first panel user %q", w.Code, w.Body.String(), first.Username)
	}

	// Replaying the callback with the pre-login cookie must not mint a second session.
	r.cookies = preLogin
	if w := r.get(callback); !strings.Contains(w.Header().Get("Location"), "oidc_error=1") {
		t.Fatalf("replayed callback = %d %q; want the error redirect", w.Code, w.Header().Get("Location"))
	}
}

func TestOIDCCallbackWithoutStartedFlowIsRefused(t *testing.T) {
	r := newOIDCLoginRig(t)
	r.start()
	r.cookies = nil // another browser: the attacker's code and state, no flow in the session
	w := r.get("/" + panel.OIDCCallbackPath + "?code=good-code&state=x")
	if !strings.Contains(w.Header().Get("Location"), "oidc_error=1") {
		t.Fatalf("callback = %d %q; want the error redirect", w.Code, w.Header().Get("Location"))
	}
	if w := r.get("/whoami"); w.Code != http.StatusUnauthorized {
		t.Fatalf("whoami = %d; want 401", w.Code)
	}
}

func TestOIDCCallbackInvalidFlowDoesNotBlockLogin(t *testing.T) {
	for _, withFlow := range []bool{false, true} {
		t.Run(fmt.Sprintf("withFlow=%t", withFlow), func(t *testing.T) {
			r := newOIDCLoginRig(t)
			for range loginLimitMaxFailures {
				if withFlow {
					r.start()
				} else {
					r.cookies = nil
				}
				r.get("/" + panel.OIDCCallbackPath + "?code=good-code&state=forged")
			}
			state := r.start()
			w := r.get("/" + panel.OIDCCallbackPath + "?code=good-code&state=" + url.QueryEscape(state))
			if w.Header().Get("Location") != "/panel/" {
				t.Fatalf("valid login after unsolicited callbacks = %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
}

func TestOIDCCallbackValidFlowFailuresStillBlockLogin(t *testing.T) {
	r := newOIDCLoginRig(t)
	for range loginLimitMaxFailures {
		state := r.start()
		r.get("/" + panel.OIDCCallbackPath + "?code=bad-code&state=" + url.QueryEscape(state))
	}
	state := r.start()
	w := r.get("/" + panel.OIDCCallbackPath + "?code=good-code&state=" + url.QueryEscape(state))
	if !strings.Contains(w.Header().Get("Location"), "oidc_error=1") {
		t.Fatalf("valid login after failed attempts = %d %q; want rate limit", w.Code, w.Header().Get("Location"))
	}
}

func TestOIDCLoginRefusedWhilePanel2FAIsOn(t *testing.T) {
	r := newOIDCLoginRig(t)
	state := r.start()
	if err := r.ctrl.settingService.SetTwoFactorEnable(true); err != nil {
		t.Fatal(err)
	}
	w := r.get("/" + panel.OIDCCallbackPath + "?code=good-code&state=" + url.QueryEscape(state))
	if !strings.Contains(w.Header().Get("Location"), "oidc_error=1") {
		t.Fatalf("callback = %d %q; want the error redirect", w.Code, w.Header().Get("Location"))
	}
	if w := r.get("/login/oidc"); !strings.Contains(w.Header().Get("Location"), "oidc_error=1") {
		t.Fatalf("start = %d %q; want the error redirect", w.Code, w.Header().Get("Location"))
	}
}
