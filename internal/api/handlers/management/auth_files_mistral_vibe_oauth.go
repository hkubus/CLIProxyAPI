package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	log "github.com/sirupsen/logrus"
)

// RequestMistralVibeToken initiates the Mistral Vibe OIDC authentication flow.
// It defaults to RFC 8628 device flow so multiple users can authenticate concurrently
// without conflicting on loopback port 8766; pass flow=browser to use loopback PKCE.
func (h *Handler) RequestMistralVibeToken(c *gin.Context) {
	ctx := context.Background()
	ctx = PopulateAuthContext(ctx, c)

	sessionProxyURL := oauthSessionProxyURLFromContext(c)
	cfg := h.oauthConfigWithProxy(sessionProxyURL)

	flow := strings.ToLower(strings.TrimSpace(c.Query("flow")))
	if flow == "" {
		if extra := oauthSessionExtraMetadataFromContext(c); extra != nil {
			if rawFlow, ok := extra["flow"].(string); ok {
				flow = strings.ToLower(strings.TrimSpace(rawFlow))
			}
		}
	}

	if flow != "browser" {
		h.requestMistralVibeDeviceToken(c, ctx, cfg, sessionProxyURL)
		return
	}

	state, errState := misc.GenerateRandomState()
	if errState != nil {
		log.Errorf("Failed to generate state parameter: %v", errState)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate state parameter"})
		return
	}

	login, errLogin := sdkAuth.BeginBrowserLogin(ctx, cfg, constant.MistralVibe, state, false)
	if errLogin != nil {
		log.WithError(errLogin).Error("failed to start mistral-vibe browser OAuth flow")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate authorization URL"})
		return
	}

	RegisterOAuthSessionWithProxy(state, constant.MistralVibe, sessionProxyURL)
	respPayload := gin.H{
		"status":     "ok",
		"url":        login.URL,
		"state":      state,
		"expires_in": int(login.Lifetime.Seconds()),
	}
	bindOAuthSessionTarget(c, state, respPayload)

	isWebUI := isWebUIRequest(c)
	var forwarder *callbackForwarder
	if isWebUI {
		targetURL, errTarget := h.managementCallbackURL("/mistral-vibe/callback")
		if errTarget != nil {
			CancelOAuthSession(state)
			log.WithError(errTarget).Error("failed to compute mistral-vibe callback target")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "callback server unavailable"})
			return
		}
		var errStart error
		if forwarder, errStart = startCallbackForwarder(mistralvibe.CallbackPort, constant.MistralVibe, targetURL); errStart != nil {
			CancelOAuthSession(state)
			log.WithError(errStart).Error("failed to start mistral-vibe callback forwarder")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start callback server"})
			return
		}
	}

	go func() {
		if isWebUI {
			defer stopCallbackForwarderInstance(mistralvibe.CallbackPort, forwarder)
		}

		authDir := ""
		if cfg != nil {
			authDir = cfg.AuthDir
		}
		waitFile := filepath.Join(authDir, fmt.Sprintf(".oauth-%s-%s.oauth", constant.MistralVibe, state))
		defer func() {
			if errRemove := os.Remove(waitFile); errRemove != nil && !errors.Is(errRemove, os.ErrNotExist) {
				log.Warn("Failed to clean up Mistral Vibe OAuth callback file")
			}
		}()

		deadline := time.Now().Add(login.Lifetime)
		var authCode string
		for {
			if !IsOAuthSessionPending(state, constant.MistralVibe) {
				return
			}
			if time.Now().After(deadline) {
				SetOAuthSessionError(state, "Timeout waiting for OAuth callback")
				return
			}
			if data, errRead := os.ReadFile(waitFile); errRead == nil {
				var payload map[string]string
				_ = json.Unmarshal(data, &payload)
				_ = os.Remove(waitFile)
				if errStr := strings.TrimSpace(payload["error"]); errStr != "" {
					SetOAuthSessionError(state, "Mistral Vibe authorization denied")
					return
				}
				if payloadState := strings.TrimSpace(payload["state"]); payloadState != "" && payloadState != state {
					SetOAuthSessionError(state, "State code error")
					return
				}
				authCode = strings.TrimSpace(payload["code"])
				break
			}
			time.Sleep(500 * time.Millisecond)
		}

		if authCode == "" {
			SetOAuthSessionError(state, "Missing authorization code")
			return
		}
		record, errComplete := sdkAuth.CompleteBrowserLogin(ctx, cfg, constant.MistralVibe, state, authCode, login.SessionData, nil)
		if errComplete != nil {
			log.Errorf("Mistral Vibe OIDC code exchange failed: %s", redactSessionProxyInString(errComplete.Error(), sessionProxyURL))
			SetOAuthSessionError(state, "Failed to exchange authorization code for tokens")
			return
		}
		if _, okSaved := h.commitAndCompleteBuiltinOAuthSession(ctx, state, constant.MistralVibe, sessionProxyURL, record, "Failed to save authentication tokens", true); !okSaved {
			return
		}
		log.Info("Mistral Vibe authentication successful")
	}()

	c.JSON(http.StatusOK, respPayload)
}

func (h *Handler) requestMistralVibeDeviceToken(c *gin.Context, ctx context.Context, cfg *config.Config, sessionProxyURL string) {
	state, errState := misc.GenerateRandomState()
	if errState != nil {
		log.Errorf("Failed to generate state parameter: %v", errState)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate state parameter"})
		return
	}

	authSvc := mistralvibe.NewMistralVibeAuth(cfg, nil)
	meta, errDisc := authSvc.Discover(ctx)
	if errDisc != nil {
		log.WithError(errDisc).Error("mistral-vibe OIDC discovery failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to discover Mistral Vibe OIDC endpoints"})
		return
	}
	deviceAuth, errDev := authSvc.RequestDeviceCode(ctx, meta)
	if errDev != nil {
		log.WithError(errDev).Error("mistral-vibe device authorization failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to start Mistral Vibe device authorization"})
		return
	}

	verificationURL := strings.TrimSpace(deviceAuth.VerificationURIComplete)
	if verificationURL == "" {
		verificationURL = strings.TrimSpace(deviceAuth.VerificationURI)
	}

	RegisterOAuthSessionWithProxy(state, constant.MistralVibe, sessionProxyURL)
	respPayload := gin.H{
		"status":                    "ok",
		"flow":                      "device",
		"url":                       verificationURL,
		"verification_uri":          deviceAuth.VerificationURI,
		"verification_uri_complete": deviceAuth.VerificationURIComplete,
		"user_code":                 deviceAuth.UserCode,
		"expires_in":                int(deviceAuth.ExpiresIn),
		"state":                     state,
	}
	bindOAuthSessionTarget(c, state, respPayload)

	go func() {
		pollCtx, cancel := context.WithTimeout(ctx, mistralvibe.DeviceSignInMaxTimeout)
		defer cancel()
		go watchOAuthSessionCancel(pollCtx, cancel, state, constant.MistralVibe)

		tokenResp, errPoll := authSvc.PollForToken(pollCtx, meta, deviceAuth)
		if errPoll != nil {
			if IsOAuthSessionPending(state, constant.MistralVibe) {
				SetOAuthSessionError(state, "Mistral Vibe device authorization failed")
			}
			return
		}
		if !IsOAuthSessionPending(state, constant.MistralVibe) {
			return
		}
		record, errFinal := sdkAuth.FinalizeMistralVibeOIDCLogin(pollCtx, authSvc, meta, tokenResp)
		if errFinal != nil {
			if IsOAuthSessionPending(state, constant.MistralVibe) {
				SetOAuthSessionError(state, "Failed to finalize Mistral Vibe authentication")
			}
			return
		}
		if _, okSaved := h.commitAndCompleteBuiltinOAuthSession(pollCtx, state, constant.MistralVibe, sessionProxyURL, record, "Failed to save authentication tokens", true); !okSaved {
			return
		}
		log.Info("Mistral Vibe device authentication successful")
	}()

	c.JSON(http.StatusOK, respPayload)
}
