package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type mistralVibeRelayCapture struct {
	path   string
	query  string
	auth   string
	org    string
	accept string
}

func TestMistralVibeGatewayRelaysCatalogAndIdentity(t *testing.T) {
	var captured []mistralVibeRelayCapture
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = append(captured, mistralVibeRelayCapture{
			path:   r.URL.Path,
			query:  r.URL.RawQuery,
			auth:   r.Header.Get("Authorization"),
			org:    r.Header.Get(mistralvibe.HeaderOrganizationID),
			accept: r.Header.Get("Accept"),
		})
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/model-catalog":
			_, _ = io.WriteString(w, `{"models":[{"id":"mistral-5-0-flash","label":"Mistral 5.0 Flash"}]}`)
		case "/v1/users/me":
			_, _ = io.WriteString(w, `{"id":"user-relay","email":"relay@example.test"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	server := newTestServer(t)
	auth := &cliproxyauth.Auth{
		ID:       "mistral-vibe-relay.json",
		Provider: constant.MistralVibe,
		Metadata: map[string]any{
			"type":            constant.MistralVibe,
			"auth_mode":       mistralvibe.AuthModeOIDC,
			"id_token":        "id-token-relay",
			"organization_id": "org-relay",
			"workspace_id":    "ws-relay",
			"base_url":        upstream.URL + "/v1",
		},
	}
	if _, err := server.handlers.AuthManager.Register(context.Background(), auth); err != nil {
		t.Fatalf("register mistral-vibe auth: %v", err)
	}

	get := func(t *testing.T, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer test-key")
		recorder := httptest.NewRecorder()
		server.engine.ServeHTTP(recorder, req)
		return recorder
	}

	t.Run("model catalog keeps the caller's query", func(t *testing.T) {
		recorder := get(t, "/v1/model-catalog?surface=vibe-code")
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", recorder.Code, recorder.Body.String())
		}
		if !strings.Contains(recorder.Body.String(), "mistral-5-0-flash") {
			t.Fatalf("catalog body was not relayed: %s", recorder.Body.String())
		}
		if len(captured) == 0 {
			t.Fatalf("upstream never saw the catalog request")
		}
		last := captured[len(captured)-1]
		if last.path != "/v1/model-catalog" || last.query != "surface=vibe-code" {
			t.Fatalf("upstream saw %s?%s, want /v1/model-catalog?surface=vibe-code", last.path, last.query)
		}
		if last.auth != "Bearer id-token-relay" {
			t.Fatalf("upstream Authorization = %q, want the stored ID token", last.auth)
		}
		if last.org != "org-relay" {
			t.Fatalf("upstream organization header = %q, want org-relay", last.org)
		}
	})

	t.Run("identity is relayed", func(t *testing.T) {
		recorder := get(t, "/v1/users/me")
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", recorder.Code, recorder.Body.String())
		}
		if !strings.Contains(recorder.Body.String(), "relay@example.test") {
			t.Fatalf("identity body was not relayed: %s", recorder.Body.String())
		}
		if last := captured[len(captured)-1]; last.path != "/v1/users/me" {
			t.Fatalf("upstream path = %q, want /v1/users/me", last.path)
		}
	})
}

func TestMistralVibeGatewayWithoutCredentialAnswersNotFound(t *testing.T) {
	server := newTestServer(t)

	for _, path := range []string{"/v1/model-catalog?surface=vibe-code", "/v1/users/me"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer test-key")
		recorder := httptest.NewRecorder()
		server.engine.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404 so a Vibe client falls back", path, recorder.Code)
		}
	}
}
