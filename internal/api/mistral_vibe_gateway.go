package api

import (
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	// A client such as the Vibe CLI resolves its model catalog and its identity
	// against its provider's base URL, which points at this proxy: /model-catalog for
	// the catalog and /users/me for the account. Both exist only upstream, on the
	// Mistral API, so the proxy relays them with the stored Vibe credential.
	mistralVibeModelCatalogPath = "/model-catalog"
	mistralVibeIdentityPath     = "/users/me"

	mistralVibeRelayTimeout  = 30 * time.Second
	mistralVibeRelayMaxBytes = 4 << 20
)

// mistralVibeModelCatalog relays the Vibe model catalog of the account behind the
// stored Mistral Vibe credential, so a client of this proxy sees Mistral's real
// catalog (context windows, capabilities) instead of a guessed one.
func (s *Server) mistralVibeModelCatalog(c *gin.Context) {
	s.relayMistralVibe(c, mistralVibeModelCatalogPath)
}

// mistralVibeIdentity relays the caller's Mistral identity, so a client of this
// proxy reports the account the credential belongs to.
func (s *Server) mistralVibeIdentity(c *gin.Context) {
	s.relayMistralVibe(c, mistralVibeIdentityPath)
}

func (s *Server) relayMistralVibe(c *gin.Context, upstreamPath string) {
	auth, creds, ok := s.mistralVibeRelayAuth()
	if !ok {
		// 404 matches a server without the endpoint, which is how a Vibe client
		// learns to fall back instead of failing the session.
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
			"message": "no mistral-vibe credential is available",
			"type":    "not_found",
		}})
		return
	}

	target := strings.TrimRight(creds.BaseURL, "/") + upstreamPath
	if rawQuery := c.Request.URL.RawQuery; rawQuery != "" {
		target += "?" + rawQuery
	}

	ctx := c.Request.Context()
	upstreamReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": gin.H{
			"message": "mistral-vibe relay: invalid upstream request",
			"type":    "bad_gateway",
		}})
		return
	}
	helps.ApplyMistralVibeHeaders(upstreamReq, creds, false, nil)

	client := helps.NewProxyAwareHTTPClient(ctx, s.getConfig(), auth, mistralVibeRelayTimeout)
	resp, err := client.Do(upstreamReq)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": gin.H{
			"message": "mistral-vibe relay: upstream request failed",
			"type":    "bad_gateway",
		}})
		return
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, mistralVibeRelayMaxBytes))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": gin.H{
			"message": "mistral-vibe relay: reading the upstream response failed",
			"type":    "bad_gateway",
		}})
		return
	}

	contentType := resp.Header.Get("Content-Type")
	if strings.TrimSpace(contentType) == "" {
		contentType = "application/json"
	}
	c.Data(resp.StatusCode, contentType, body)
}

// mistralVibeRelayAuth returns the first usable Mistral Vibe credential: the one a
// relay uses when the request names no auth of its own.
func (s *Server) mistralVibeRelayAuth() (*cliproxyauth.Auth, helps.MistralVibeCredentials, bool) {
	if s == nil || s.handlers == nil || s.handlers.AuthManager == nil {
		return nil, helps.MistralVibeCredentials{}, false
	}
	for _, auth := range s.handlers.AuthManager.List() {
		if auth == nil || auth.Disabled || auth.Provider != constant.MistralVibe {
			continue
		}
		creds := helps.ResolveMistralVibeCredentials(auth)
		if strings.TrimSpace(creds.BearerToken) == "" {
			continue
		}
		return auth, creds, true
	}
	return nil, helps.MistralVibeCredentials{}, false
}
