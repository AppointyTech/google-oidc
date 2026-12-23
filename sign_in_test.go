package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TestSignIn runs a whole sign-in against a local identity provider.
func TestSignIn(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var idToken string
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	defer idp.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer": idp.URL, "jwks_uri": idp.URL + "/keys", "authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint": idp.URL + "/token", "end_session_endpoint": idp.URL + "/end",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token": "access", "token_type": "Bearer", "refresh_token": "refresh", "expires_in": 3600, "id_token": idToken,
		})
	})

	middleware, err := OpenIDConnect(idp.URL, "client", "secret", WithTLSAutoSwitch(false))
	if err != nil {
		t.Fatal(err)
	}
	handler := middleware(http.NotFoundHandler())

	for _, tt := range []struct {
		name, audience string
		expiry         time.Duration
		badNonce       bool
		status         int
	}{
		{name: "valid", audience: "client", expiry: time.Hour, status: http.StatusFound},
		{name: "other audience", audience: "other", expiry: time.Hour, status: http.StatusInternalServerError},
		{name: "expired", audience: "client", expiry: -time.Hour, status: http.StatusInternalServerError},
		{name: "wrong nonce", audience: "client", expiry: time.Hour, badNonce: true, status: http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start := httptest.NewRecorder()
			handler.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "/oidc/sign-in", nil))
			target, err := url.Parse(start.Header().Get("Location"))
			if start.Code != http.StatusFound || err != nil || !strings.HasPrefix(target.String(), idp.URL+"/authorize") {
				t.Fatalf("sign-in answered %d to %q", start.Code, target)
			}
			nonce := target.Query().Get("nonce")
			if tt.badNonce {
				nonce = "wrong"
			}
			idToken, err = jwt.Signed(signer).Claims(map[string]interface{}{
				"iss": idp.URL, "aud": tt.audience, "sub": "user", "nonce": nonce,
				"iat": time.Now().Unix(), "exp": time.Now().Add(tt.expiry).Unix(),
			}).Serialize()
			if err != nil {
				t.Fatal(err)
			}

			form := url.Values{"state": {target.Query().Get("state")}, "code": {"code"}}
			req := httptest.NewRequest(http.MethodPost, "/oidc/sign-in-oidc", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range start.Result().Cookies() {
				req.AddCookie(c)
			}
			done := httptest.NewRecorder()
			handler.ServeHTTP(done, req)
			if done.Code != tt.status {
				t.Fatalf("callback answered %d (%s), want %d", done.Code, strings.TrimSpace(done.Body.String()), tt.status)
			}
			access := ""
			for _, c := range done.Result().Cookies() {
				if c.Name == "oidc" {
					access = c.Value
				}
			}
			if want := map[bool]string{true: "access", false: ""}[tt.status == http.StatusFound]; access != want {
				t.Errorf("session cookie = %q, want %q", access, want)
			}
		})
	}
}
