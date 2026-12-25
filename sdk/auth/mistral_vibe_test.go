package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func makeMistralVibeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT"})
	pl, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl) + ".sig"
}

func TestMistralVibeOAuthProviderRegistration(t *testing.T) {
	p, ok := LookupOAuthProvider(constant.MistralVibe)
	if !ok {
		t.Fatalf("expected %q to be registered in OAuth providers", constant.MistralVibe)
	}
	if p.BrowserSession != constant.MistralVibe || p.RefreshFamily != constant.MistralVibe {
		t.Fatalf("unexpected OAuthProvider entry: %+v", p)
	}
	for _, alias := range []string{"mistral-vibe", "mistral", "vibe", "mistral_vibe"} {
		if got := OAuthSessionProvider(alias); got != constant.MistralVibe {
			t.Fatalf("OAuthSessionProvider(%q) = %q, want %q", alias, got, constant.MistralVibe)
		}
	}
}

func TestRefreshMistralVibeAndBuiltInRefreshReason(t *testing.T) {
	idTok2 := makeMistralVibeTestJWT(t, map[string]any{
		"sub":   "sub-99",
		"email": "user@mistral.test",
		"exp":   time.Now().Add(2 * time.Hour).Unix(),
	})

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/oauth2/auth",
				"token_endpoint":         srv.URL + "/oauth2/token",
			})
		case "/oauth2/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "ref-old" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "acc-new",
				"id_token":      idTok2,
				"refresh_token": "ref-new",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/v1/users/me/workspaces":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workspaces": []map[string]any{
					{"id": "ws-discovered", "organization_id": "org-discovered"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oidcAuth := &coreauth.Auth{
		ID:       "mistral-vibe-user.json",
		Provider: constant.MistralVibe,
		Metadata: map[string]any{
			"type":          constant.MistralVibe,
			"auth_mode":     mistralvibe.AuthModeOIDC,
			"issuer":        srv.URL,
			"client_id":     "test-client",
			"audience":      srv.URL,
			"base_url":      srv.URL + "/v1",
			"refresh_token": "ref-old",
		},
	}

	if reason := BuiltInRefreshReason(oidcAuth); reason != "" {
		t.Fatalf("expected empty BuiltInRefreshReason for OIDC auth, got %q", reason)
	}

	apiKeyAuth := BuildMistralVibeAPIKeyAuth("sk-test-123", "mykey", "")
	if reason := BuiltInRefreshReason(apiKeyAuth); reason != "api_key_credential" {
		t.Fatalf("expected api_key_credential for API key auth, got %q", reason)
	}

	res, err := RefreshCredential(context.Background(), nil, oidcAuth, srv.Client())
	if err != nil {
		t.Fatalf("RefreshCredential: %v", err)
	}
	if !res.Acquired || res.Auth == nil {
		t.Fatalf("expected acquired refresh result, got %+v", res)
	}
	if res.Auth.Metadata["id_token"] != idTok2 || res.Auth.Metadata["refresh_token"] != "ref-new" {
		t.Fatalf("unexpected refreshed metadata: %+v", res.Auth.Metadata)
	}
	if res.Auth.Attributes["organization_id"] != "org-discovered" || res.Auth.Attributes["workspace_id"] != "ws-discovered" {
		t.Fatalf("expected lazily discovered tenant attributes, got %+v", res.Auth.Attributes)
	}
}
