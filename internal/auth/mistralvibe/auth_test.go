package mistralvibe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	headerBytes, errHeader := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT"})
	if errHeader != nil {
		t.Fatalf("marshal header: %v", errHeader)
	}
	payloadBytes, errPayload := json.Marshal(claims)
	if errPayload != nil {
		t.Fatalf("marshal payload: %v", errPayload)
	}
	return base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes) + ".signature"
}

func TestGeneratePKCECodesAndNonce(t *testing.T) {
	pkce, err := GeneratePKCECodes()
	if err != nil {
		t.Fatalf("GeneratePKCECodes: %v", err)
	}
	if pkce.CodeVerifier == "" || pkce.CodeChallenge == "" {
		t.Fatalf("expected non-empty PKCE verifier and challenge")
	}
	if pkce.CodeVerifier == pkce.CodeChallenge {
		t.Fatalf("expected S256 challenge to differ from verifier")
	}
	nonce, errNonce := GenerateNonce()
	if errNonce != nil || nonce == "" {
		t.Fatalf("GenerateNonce failed: %v", errNonce)
	}
}

func TestParseIDTokenClaims(t *testing.T) {
	exp := time.Now().Add(1 * time.Hour).Unix()
	token := makeTestJWT(t, map[string]any{
		"sub":   "user-123",
		"email": "dev@example.com",
		"name":  "Dev User",
		"exp":   exp,
	})
	claims, err := ParseIDTokenClaims(token)
	if err != nil {
		t.Fatalf("ParseIDTokenClaims: %v", err)
	}
	if claims.Subject != "user-123" || claims.Email != "dev@example.com" || claims.Name != "Dev User" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.ExpiresAt.Unix() != exp {
		t.Fatalf("expected exp %d, got %d", exp, claims.ExpiresAt.Unix())
	}
}

func TestDiscoverAndBuildAuthorizationURL(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                        srv.URL,
			"authorization_endpoint":        srv.URL + "/oauth2/auth",
			"token_endpoint":                srv.URL + "/oauth2/token",
			"device_authorization_endpoint": srv.URL + "/oauth2/device/auth",
			"userinfo_endpoint":             srv.URL + "/userinfo",
		})
	}))
	defer srv.Close()

	svc := NewMistralVibeAuthWithConfig(nil, srv.Client(), OIDCConfig{
		Issuer:     srv.URL,
		ClientID:   "test-client",
		Audience:   "https://api.mistral.ai",
		Scope:      DefaultScope,
		APIBaseURL: DefaultAPIBaseURL,
	})
	meta, err := svc.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if meta.TokenEndpoint != srv.URL+"/oauth2/token" {
		t.Fatalf("unexpected token_endpoint: %s", meta.TokenEndpoint)
	}

	authURL, errURL := svc.BuildAuthorizationURL(meta, DefaultRedirectURI, "challenge-xyz", "state-123", "nonce-456")
	if errURL != nil {
		t.Fatalf("BuildAuthorizationURL: %v", errURL)
	}
	parsed, errParse := url.Parse(authURL)
	if errParse != nil {
		t.Fatalf("parse auth URL: %v", errParse)
	}
	q := parsed.Query()
	if q.Get("client_id") != "test-client" ||
		q.Get("redirect_uri") != DefaultRedirectURI ||
		q.Get("code_challenge") != "challenge-xyz" ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("state") != "state-123" ||
		q.Get("nonce") != "nonce-456" ||
		q.Get("audience") != "https://api.mistral.ai" ||
		q.Get("scope") != DefaultScope {
		t.Fatalf("unexpected auth URL query: %v", q)
	}
}

func TestDeviceFlowPollAndRefresh(t *testing.T) {
	var pollCount atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                        srv.URL,
				"authorization_endpoint":        srv.URL + "/oauth2/auth",
				"token_endpoint":                srv.URL + "/oauth2/token",
				"device_authorization_endpoint": srv.URL + "/oauth2/device/auth",
			})
		case "/oauth2/device/auth":
			_ = r.ParseForm()
			if r.Form.Get("client_id") != "test-client" || r.Form.Get("audience") != srv.URL {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dev-code-1",
				"user_code":                 "ABCD-1234",
				"verification_uri":          srv.URL + "/activate",
				"verification_uri_complete": srv.URL + "/activate?code=ABCD-1234",
				"expires_in":                120,
				"interval":                  1,
			})
		case "/oauth2/token":
			_ = r.ParseForm()
			switch r.Form.Get("grant_type") {
			case DeviceCodeGrantType:
				attempt := pollCount.Add(1)
				if attempt == 1 {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
					return
				}
				if attempt == 2 {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "slow_down"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-1",
					"id_token":      "id-1",
					"refresh_token": "ref-1",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			case "refresh_token":
				if r.Form.Get("refresh_token") == "bad-refresh" {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error":             "invalid_grant",
						"error_description": "refresh token expired",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-2",
					"id_token":      "id-2",
					"refresh_token": "ref-2",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			}
		case "/v1/users/me/workspaces":
			if r.Header.Get("Authorization") != "Bearer id-1" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workspaces": []map[string]any{
					{"id": "ws-1", "organization_id": "org-1", "name": "Default"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewMistralVibeAuthWithConfig(nil, srv.Client(), OIDCConfig{
		Issuer:     srv.URL,
		ClientID:   "test-client",
		Audience:   srv.URL,
		Scope:      DefaultScope,
		APIBaseURL: srv.URL + "/v1",
	})
	svc.pollSleep = func(context.Context, time.Duration) error { return nil }

	meta, err := svc.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	devAuth, errDev := svc.RequestDeviceCode(context.Background(), meta)
	if errDev != nil {
		t.Fatalf("RequestDeviceCode: %v", errDev)
	}
	if devAuth.UserCode != "ABCD-1234" {
		t.Fatalf("unexpected user_code: %s", devAuth.UserCode)
	}

	tokens, errPoll := svc.PollForToken(context.Background(), meta, devAuth)
	if errPoll != nil {
		t.Fatalf("PollForToken: %v", errPoll)
	}
	if tokens.IDToken != "id-1" || tokens.RefreshToken != "ref-1" {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}

	tenant, errTenant := svc.DiscoverWorkspace(context.Background(), tokens.IDToken, "")
	if errTenant != nil {
		t.Fatalf("DiscoverWorkspace: %v", errTenant)
	}
	if tenant.OrganizationID != "org-1" || tenant.WorkspaceID != "ws-1" {
		t.Fatalf("unexpected tenant: %+v", tenant)
	}

	refreshed, errRefresh := svc.RefreshTokens(context.Background(), "ref-1")
	if errRefresh != nil {
		t.Fatalf("RefreshTokens: %v", errRefresh)
	}
	if refreshed.IDToken != "id-2" || refreshed.RefreshToken != "ref-2" {
		t.Fatalf("unexpected refreshed tokens: %+v", refreshed)
	}

	_, errBad := svc.RefreshTokens(context.Background(), "bad-refresh")
	if !errors.Is(errBad, ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant, got %v", errBad)
	}
}

func TestImportLocalCredentials(t *testing.T) {
	t.Run("imports OIDC file store session", func(t *testing.T) {
		dir := t.TempDir()
		idTok := makeTestJWT(t, map[string]any{
			"sub":   "sub-42",
			"email": "vibe@example.com",
			"exp":   time.Now().Add(time.Hour).Unix(),
		})
		entryBytes, err := json.Marshal(map[string]any{
			"version":       1,
			"issuer":        DefaultIssuer,
			"client_id":     DefaultClientID,
			"audience":      DefaultAudience,
			"subject":       "sub-42",
			"access_token":  "acc-local",
			"refresh_token": "ref-local",
			"id_token":      idTok,
			"expires_at":    time.Now().Add(time.Hour).Unix(),
			"tenant": map[string]any{
				"organization_id": "org-local",
				"workspace_id":    "ws-local",
			},
		})
		if err != nil {
			t.Fatalf("marshal entry: %v", err)
		}
		storeBytes, errStore := json.Marshal(map[string]any{
			"version": 1,
			"entries": map[string]string{
				"cli-oidc:v1:tokens": string(entryBytes),
			},
		})
		if errStore != nil {
			t.Fatalf("marshal store: %v", errStore)
		}
		if errWrite := os.WriteFile(filepath.Join(dir, "oidc_tokens.json"), storeBytes, 0600); errWrite != nil {
			t.Fatalf("write oidc_tokens.json: %v", errWrite)
		}

		res, errImport := ImportLocalCredentials(dir)
		if errImport != nil {
			t.Fatalf("ImportLocalCredentials: %v", errImport)
		}
		if res.AuthMode != AuthModeOIDC || res.Email != "vibe@example.com" || res.OrganizationID != "org-local" || res.WorkspaceID != "ws-local" {
			t.Fatalf("unexpected import result: %+v", res)
		}
	})

	t.Run("falls back to .env MISTRAL_API_KEY", func(t *testing.T) {
		dir := t.TempDir()
		if errWrite := os.WriteFile(filepath.Join(dir, ".env"), []byte("MISTRAL_API_KEY=sk-mistral-test\n"), 0600); errWrite != nil {
			t.Fatalf("write .env: %v", errWrite)
		}
		res, errImport := ImportLocalCredentials(dir)
		if errImport != nil {
			t.Fatalf("ImportLocalCredentials: %v", errImport)
		}
		if res.AuthMode != AuthModeAPIKey || res.APIKey != "sk-mistral-test" {
			t.Fatalf("unexpected API key import result: %+v", res)
		}
	})
}

func TestMultiUserCredentialFileNamesDistinct(t *testing.T) {
	alice := CredentialFileName("alice@example.com", "sub-alice", "org-1", "ws-1")
	bob := CredentialFileName("bob@example.com", "sub-bob", "org-2", "ws-2")
	aliceOrg2 := CredentialFileName("alice@example.com", "sub-alice", "org-9", "ws-9")
	aliceRepeat := CredentialFileName("alice@example.com", "sub-alice", "org-1", "ws-1")

	if alice == bob {
		t.Fatalf("expected distinct filenames for different users, got %q", alice)
	}
	if alice == aliceOrg2 {
		t.Fatalf("expected distinct filenames for same user in different orgs, got %q", alice)
	}
	if alice != aliceRepeat {
		t.Fatalf("expected deterministic filename for same user+org+workspace: %q vs %q", alice, aliceRepeat)
	}

	k1 := APIKeyCredentialFileName("", "sk-key-one-1234567890")
	k2 := APIKeyCredentialFileName("", "sk-key-two-0987654321")
	if k1 == k2 {
		t.Fatalf("expected distinct filenames for different API keys, got %q", k1)
	}
}
