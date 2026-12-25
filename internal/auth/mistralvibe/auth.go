package mistralvibe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/joho/godotenv"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

var (
	// ErrInvalidGrant indicates the OIDC refresh token was permanently rejected.
	ErrInvalidGrant = errors.New("mistral-vibe: OIDC refresh token rejected (invalid_grant)")

	// ErrDeviceFlowUnsupported indicates the OIDC issuer does not support RFC 8628 device flow.
	ErrDeviceFlowUnsupported = errors.New("mistral-vibe: OIDC issuer does not support device flow")

	refreshGroup singleflight.Group
)

const (
	defaultDevicePollInterval = 5 * time.Second
	minDevicePollInterval     = 1 * time.Second
	maxRetryAfter             = 60 * time.Second
	deviceSlowDownIncrement   = 5 * time.Second
	workspacePageSize         = 100
	maxWorkspacePages         = 10
)

// OIDCConfig describes the OIDC registration settings for Mistral Vibe.
type OIDCConfig struct {
	Issuer     string
	ClientID   string
	Audience   string
	Scope      string
	APIBaseURL string
}

// ResolveOIDCConfig resolves Mistral Vibe OIDC settings from environment overrides and defaults.
func ResolveOIDCConfig() OIDCConfig {
	issuer := strings.TrimRight(strings.TrimSpace(os.Getenv(EnvIssuer)), "/")
	if issuer == "" {
		issuer = DefaultIssuer
	}
	clientID := strings.TrimSpace(os.Getenv(EnvClientID))
	if clientID == "" && issuer == DefaultIssuer {
		clientID = DefaultClientID
	}
	audience := strings.TrimRight(strings.TrimSpace(os.Getenv(EnvAudience)), "/")
	if audience == "" && issuer == DefaultIssuer {
		audience = DefaultAudience
	}
	scope := strings.TrimSpace(os.Getenv(EnvScope))
	if scope == "" {
		scope = DefaultScope
	}
	apiBaseURL := DefaultAPIBaseURL
	if audience != "" && audience != DefaultAudience {
		apiBaseURL = strings.TrimRight(audience, "/") + "/v1"
	}
	return OIDCConfig{
		Issuer:     issuer,
		ClientID:   clientID,
		Audience:   audience,
		Scope:      scope,
		APIBaseURL: apiBaseURL,
	}
}

// OIDCMetadata holds the endpoints discovered from /.well-known/openid-configuration.
type OIDCMetadata struct {
	Issuer                      string `json:"issuer"`
	AuthorizationEndpoint       string `json:"authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"`
	UserInfoEndpoint            string `json:"userinfo_endpoint,omitempty"`
	RevocationEndpoint          string `json:"revocation_endpoint,omitempty"`
}

// DefaultOIDCMetadata returns the built-in metadata for https://auth.mistral.ai.
func DefaultOIDCMetadata() *OIDCMetadata {
	return &OIDCMetadata{
		Issuer:                      DefaultIssuer,
		AuthorizationEndpoint:       DefaultAuthorizationEndpoint,
		TokenEndpoint:               DefaultTokenEndpoint,
		DeviceAuthorizationEndpoint: DefaultDeviceAuthorizationEndpoint,
		UserInfoEndpoint:            DefaultUserInfoEndpoint,
	}
}

// TokenResponse represents an OIDC token endpoint response.
type TokenResponse struct {
	AccessToken  string  `json:"access_token"`
	RefreshToken string  `json:"refresh_token,omitempty"`
	IDToken      string  `json:"id_token,omitempty"`
	TokenType    string  `json:"token_type"`
	Scope        string  `json:"scope,omitempty"`
	ExpiresIn    float64 `json:"expires_in"`
}

// DeviceAuthorization represents an RFC 8628 device authorization response.
type DeviceAuthorization struct {
	DeviceCode              string  `json:"device_code"`
	UserCode                string  `json:"user_code"`
	VerificationURI         string  `json:"verification_uri"`
	VerificationURIComplete string  `json:"verification_uri_complete,omitempty"`
	ExpiresIn               float64 `json:"expires_in"`
	Interval                float64 `json:"interval,omitempty"`
}

// Tenant holds the Mistral organization and workspace identifiers attached to OIDC API calls.
type Tenant struct {
	OrganizationID string `json:"organization_id"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
}

// UserInfo holds basic OIDC user profile details.
type UserInfo struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// OAuthErrorResponse represents a standard OAuth 2.0 error response payload.
type OAuthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// MistralVibeAuth coordinates Mistral Vibe OIDC discovery, browser PKCE,
// RFC 8628 device flow, token refresh, and workspace tenant discovery.
type MistralVibeAuth struct {
	httpClient   *http.Client
	oidcConfig   OIDCConfig
	metadata     *OIDCMetadata
	pollSleep    func(ctx context.Context, d time.Duration) error
	minPollDelay time.Duration
}

// NewMistralVibeAuth constructs a proxy-aware Mistral Vibe auth client.
func NewMistralVibeAuth(cfg *config.Config, httpClient *http.Client) *MistralVibeAuth {
	return NewMistralVibeAuthWithConfig(cfg, httpClient, ResolveOIDCConfig())
}

// NewMistralVibeAuthWithConfig constructs a Mistral Vibe auth client with explicit OIDC settings.
func NewMistralVibeAuthWithConfig(cfg *config.Config, httpClient *http.Client, oidcCfg OIDCConfig) *MistralVibeAuth {
	if httpClient == nil {
		client := &http.Client{Timeout: TokenTimeout}
		if cfg != nil {
			client = util.SetProxy(&cfg.SDKConfig, client)
		}
		httpClient = client
	}
	if oidcCfg.Issuer == "" {
		oidcCfg.Issuer = DefaultIssuer
	}
	if oidcCfg.ClientID == "" && oidcCfg.Issuer == DefaultIssuer {
		oidcCfg.ClientID = DefaultClientID
	}
	if oidcCfg.Audience == "" && oidcCfg.Issuer == DefaultIssuer {
		oidcCfg.Audience = DefaultAudience
	}
	if oidcCfg.Scope == "" {
		oidcCfg.Scope = DefaultScope
	}
	if oidcCfg.APIBaseURL == "" {
		oidcCfg.APIBaseURL = DefaultAPIBaseURL
	}
	return &MistralVibeAuth{
		httpClient:   httpClient,
		oidcConfig:   oidcCfg,
		minPollDelay: minDevicePollInterval,
		pollSleep: func(ctx context.Context, d time.Duration) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		},
	}
}

// Config returns the effective OIDC configuration.
func (a *MistralVibeAuth) Config() OIDCConfig {
	if a == nil {
		return ResolveOIDCConfig()
	}
	return a.oidcConfig
}

// SetMetadata pre-populates discovered OIDC endpoints (useful for tests or offline overrides).
func (a *MistralVibeAuth) SetMetadata(meta *OIDCMetadata) {
	if a != nil {
		a.metadata = meta
	}
}

// Discover fetches the OIDC discovery document from {issuer}/.well-known/openid-configuration.
func (a *MistralVibeAuth) Discover(ctx context.Context) (*OIDCMetadata, error) {
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	if a.metadata != nil {
		return a.metadata, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := strings.TrimRight(a.oidcConfig.Issuer, "/") + "/.well-known/openid-configuration"
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if errReq != nil {
		return nil, fmt.Errorf("mistral-vibe: create discovery request: %w", errReq)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, errDo := a.httpClient.Do(req)
	if errDo != nil {
		return nil, fmt.Errorf("mistral-vibe: OIDC discovery failed: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe discovery: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, fmt.Errorf("mistral-vibe: read discovery response: %w", errRead)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mistral-vibe: OIDC discovery failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var meta OIDCMetadata
	if errUnmarshal := json.Unmarshal(body, &meta); errUnmarshal != nil {
		return nil, fmt.Errorf("mistral-vibe: parse discovery document: %w", errUnmarshal)
	}
	if strings.TrimRight(strings.TrimSpace(meta.Issuer), "/") != strings.TrimRight(a.oidcConfig.Issuer, "/") {
		return nil, fmt.Errorf("mistral-vibe: OIDC discovery issuer mismatch: got %q, expected %q", meta.Issuer, a.oidcConfig.Issuer)
	}
	if strings.TrimSpace(meta.AuthorizationEndpoint) == "" || strings.TrimSpace(meta.TokenEndpoint) == "" {
		return nil, fmt.Errorf("mistral-vibe: OIDC discovery document missing required endpoints")
	}
	a.metadata = &meta
	return &meta, nil
}

// BuildAuthorizationURL constructs the PKCE S256 OIDC authorization URL matching Mistral Vibe CLI.
func (a *MistralVibeAuth) BuildAuthorizationURL(meta *OIDCMetadata, redirectURI, codeChallenge, state, nonce string) (string, error) {
	authEndpoint := DefaultAuthorizationEndpoint
	if meta != nil && strings.TrimSpace(meta.AuthorizationEndpoint) != "" {
		authEndpoint = strings.TrimSpace(meta.AuthorizationEndpoint)
	}
	parsed, errParse := url.Parse(authEndpoint)
	if errParse != nil {
		return "", fmt.Errorf("mistral-vibe: invalid authorization endpoint: %w", errParse)
	}
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = DefaultRedirectURI
	}
	q := parsed.Query()
	q.Set("response_type", "code")
	q.Set("client_id", a.oidcConfig.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", a.oidcConfig.Scope)
	q.Set("state", state)
	if strings.TrimSpace(nonce) != "" {
		q.Set("nonce", nonce)
	}
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	if strings.TrimSpace(a.oidcConfig.Audience) != "" {
		q.Set("audience", a.oidcConfig.Audience)
	}
	parsed.RawQuery = q.Encode()
	return parsed.String(), nil
}

// ExchangeCodeForTokens exchanges an authorization code and PKCE verifier for OIDC tokens.
func (a *MistralVibeAuth) ExchangeCodeForTokens(ctx context.Context, meta *OIDCMetadata, code, redirectURI, codeVerifier string) (*TokenResponse, error) {
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tokenEndpoint := DefaultTokenEndpoint
	if meta != nil && strings.TrimSpace(meta.TokenEndpoint) != "" {
		tokenEndpoint = strings.TrimSpace(meta.TokenEndpoint)
	} else if discovered, errDisc := a.Discover(ctx); errDisc == nil && discovered != nil {
		tokenEndpoint = discovered.TokenEndpoint
	}
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = DefaultRedirectURI
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", a.oidcConfig.ClientID)
	form.Set("code", strings.TrimSpace(code))
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", strings.TrimSpace(codeVerifier))

	return a.postTokenForm(ctx, tokenEndpoint, form)
}

// RequestDeviceCode starts an RFC 8628 device authorization flow.
func (a *MistralVibeAuth) RequestDeviceCode(ctx context.Context, meta *OIDCMetadata) (*DeviceAuthorization, error) {
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if meta == nil {
		var errDisc error
		meta, errDisc = a.Discover(ctx)
		if errDisc != nil {
			return nil, errDisc
		}
	}
	endpoint := strings.TrimSpace(meta.DeviceAuthorizationEndpoint)
	if endpoint == "" {
		return nil, ErrDeviceFlowUnsupported
	}

	form := url.Values{}
	form.Set("client_id", a.oidcConfig.ClientID)
	form.Set("scope", a.oidcConfig.Scope)
	if strings.TrimSpace(a.oidcConfig.Audience) != "" {
		form.Set("audience", a.oidcConfig.Audience)
	}

	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if errReq != nil {
		return nil, fmt.Errorf("mistral-vibe: create device authorization request: %w", errReq)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, errDo := a.httpClient.Do(req)
	if errDo != nil {
		return nil, fmt.Errorf("mistral-vibe: device authorization request failed: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe device auth: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, fmt.Errorf("mistral-vibe: read device authorization response: %w", errRead)
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		var errResp OAuthErrorResponse
		if json.Unmarshal(body, &errResp) == nil && errResp.Error == "unauthorized_client" {
			return nil, ErrDeviceFlowUnsupported
		}
		return nil, fmt.Errorf("mistral-vibe: device authorization rejected (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mistral-vibe: device authorization failed (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var deviceAuth DeviceAuthorization
	if errUnmarshal := json.Unmarshal(body, &deviceAuth); errUnmarshal != nil {
		return nil, fmt.Errorf("mistral-vibe: parse device authorization response: %w", errUnmarshal)
	}
	if strings.TrimSpace(deviceAuth.DeviceCode) == "" || strings.TrimSpace(deviceAuth.UserCode) == "" || strings.TrimSpace(deviceAuth.VerificationURI) == "" {
		return nil, fmt.Errorf("mistral-vibe: incomplete device authorization response")
	}
	if deviceAuth.Interval <= 0 {
		deviceAuth.Interval = defaultDevicePollInterval.Seconds()
	}
	return &deviceAuth, nil
}

// PollForToken polls the OIDC token endpoint for RFC 8628 device authorization completion.
func (a *MistralVibeAuth) PollForToken(ctx context.Context, meta *OIDCMetadata, deviceAuth *DeviceAuthorization) (*TokenResponse, error) {
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	if deviceAuth == nil || strings.TrimSpace(deviceAuth.DeviceCode) == "" {
		return nil, fmt.Errorf("mistral-vibe: device authorization is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if meta == nil {
		var errDisc error
		meta, errDisc = a.Discover(ctx)
		if errDisc != nil {
			return nil, errDisc
		}
	}

	interval := time.Duration(deviceAuth.Interval * float64(time.Second))
	if interval < a.minPollDelay {
		interval = a.minPollDelay
	}
	expiresIn := DeviceSignInMaxTimeout
	if deviceAuth.ExpiresIn > 0 {
		candidate := time.Duration(deviceAuth.ExpiresIn * float64(time.Second))
		if candidate < expiresIn {
			expiresIn = candidate
		}
	}
	deadline := time.Now().Add(expiresIn)
	nextWait := interval

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("mistral-vibe: device code expired; retry sign-in")
		}
		waitDur := nextWait
		if waitDur > remaining {
			waitDur = remaining
		}
		if errSleep := a.pollSleep(ctx, waitDur); errSleep != nil {
			return nil, errSleep
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("mistral-vibe: device code expired; retry sign-in")
		}

		tokenResp, slowDown, retryAfter, shouldContinue, errPoll := a.pollDeviceOnce(ctx, meta.TokenEndpoint, deviceAuth.DeviceCode)
		if errPoll != nil {
			return nil, errPoll
		}
		if tokenResp != nil {
			return tokenResp, nil
		}
		if !shouldContinue {
			return nil, fmt.Errorf("mistral-vibe: device sign-in did not complete")
		}
		if slowDown {
			interval += deviceSlowDownIncrement
		}
		nextWait = interval
		if retryAfter > nextWait {
			nextWait = retryAfter
		}
	}
}

func (a *MistralVibeAuth) pollDeviceOnce(ctx context.Context, tokenEndpoint, deviceCode string) (*TokenResponse, bool, time.Duration, bool, error) {
	form := url.Values{}
	form.Set("grant_type", DeviceCodeGrantType)
	form.Set("device_code", deviceCode)
	form.Set("client_id", a.oidcConfig.ClientID)

	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if errReq != nil {
		return nil, false, 0, false, fmt.Errorf("mistral-vibe: create device poll request: %w", errReq)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, errDo := a.httpClient.Do(req)
	if errDo != nil {
		return nil, false, 0, false, fmt.Errorf("mistral-vibe: device poll failed: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe device poll: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, false, 0, false, fmt.Errorf("mistral-vibe: read device poll response: %w", errRead)
	}

	if resp.StatusCode == http.StatusOK {
		tokenResp, errParse := parseTokenResponse(body)
		if errParse != nil {
			return nil, false, 0, false, errParse
		}
		return tokenResp, false, 0, false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		return nil, true, retryAfter, true, nil
	}
	if resp.StatusCode == http.StatusBadRequest {
		var errResp OAuthErrorResponse
		if json.Unmarshal(body, &errResp) == nil {
			switch errResp.Error {
			case "authorization_pending":
				return nil, false, 0, true, nil
			case "slow_down":
				return nil, true, 0, true, nil
			case "access_denied":
				return nil, false, 0, false, fmt.Errorf("mistral-vibe: OIDC sign-in was denied")
			case "expired_token":
				return nil, false, 0, false, fmt.Errorf("mistral-vibe: OIDC device code expired; retry sign-in")
			}
		}
	}
	return nil, false, 0, false, fmt.Errorf("mistral-vibe: device poll failed (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

// RefreshTokens exchanges a refresh token for renewed OIDC tokens with singleflight deduplication.
func (a *MistralVibeAuth) RefreshTokens(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return nil, fmt.Errorf("mistral-vibe: refresh token is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	flightKey := a.oidcConfig.Issuer + ":" + a.oidcConfig.ClientID + ":" + refreshToken
	val, errFlight, _ := refreshGroup.Do(flightKey, func() (any, error) {
		return a.refreshTokensOnce(context.WithoutCancel(ctx), refreshToken)
	})
	if errFlight != nil {
		return nil, errFlight
	}
	tokenResp, ok := val.(*TokenResponse)
	if !ok || tokenResp == nil {
		return nil, fmt.Errorf("mistral-vibe: invalid refresh singleflight result")
	}
	return tokenResp, nil
}

func (a *MistralVibeAuth) refreshTokensOnce(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	tokenEndpoint := DefaultTokenEndpoint
	if meta, errDisc := a.Discover(ctx); errDisc == nil && meta != nil && strings.TrimSpace(meta.TokenEndpoint) != "" {
		tokenEndpoint = strings.TrimSpace(meta.TokenEndpoint)
	} else if a.oidcConfig.Issuer != DefaultIssuer {
		return nil, errDisc
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", a.oidcConfig.ClientID)
	form.Set("refresh_token", refreshToken)

	return a.postTokenForm(ctx, tokenEndpoint, form)
}

func (a *MistralVibeAuth) postTokenForm(ctx context.Context, endpoint string, form url.Values) (*TokenResponse, error) {
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if errReq != nil {
		return nil, fmt.Errorf("mistral-vibe: create token request: %w", errReq)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, errDo := a.httpClient.Do(req)
	if errDo != nil {
		return nil, fmt.Errorf("mistral-vibe: token request failed: %w", errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe token exchange: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, fmt.Errorf("mistral-vibe: read token response: %w", errRead)
	}
	if resp.StatusCode != http.StatusOK {
		var errResp OAuthErrorResponse
		if json.Unmarshal(body, &errResp) == nil && errResp.Error == "invalid_grant" {
			return nil, fmt.Errorf("%w: %s", ErrInvalidGrant, strings.TrimSpace(errResp.ErrorDescription))
		}
		return nil, fmt.Errorf("mistral-vibe: token request failed (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return parseTokenResponse(body)
}

func parseTokenResponse(body []byte) (*TokenResponse, error) {
	var tokenResp TokenResponse
	if errUnmarshal := json.Unmarshal(body, &tokenResp); errUnmarshal != nil {
		return nil, fmt.Errorf("mistral-vibe: parse token response: %w", errUnmarshal)
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return nil, fmt.Errorf("mistral-vibe: token response missing access_token")
	}
	if tokenResp.TokenType != "" && !strings.EqualFold(tokenResp.TokenType, "bearer") {
		return nil, fmt.Errorf("mistral-vibe: unsupported token_type %q", tokenResp.TokenType)
	}
	if math.IsNaN(tokenResp.ExpiresIn) || math.IsInf(tokenResp.ExpiresIn, 0) || tokenResp.ExpiresIn <= 0 {
		tokenResp.ExpiresIn = 3600
	}
	return &tokenResp, nil
}

// DiscoverWorkspace resolves the Mistral organization and workspace for an OIDC ID token.
// Explicit VIBE_CLI_OIDC_ORGANIZATION_ID / VIBE_CLI_OIDC_WORKSPACE_ID environment variables
// take precedence, matching Mistral Vibe CLI behavior.
func (a *MistralVibeAuth) DiscoverWorkspace(ctx context.Context, idToken, preferredWorkspaceID string) (*Tenant, error) {
	if orgOverride := strings.TrimSpace(os.Getenv(EnvOrganizationID)); orgOverride != "" {
		wsOverride := strings.TrimSpace(preferredWorkspaceID)
		if wsOverride == "" {
			wsOverride = strings.TrimSpace(os.Getenv(EnvWorkspaceID))
		}
		return &Tenant{
			OrganizationID: orgOverride,
			WorkspaceID:    wsOverride,
		}, nil
	}
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	idToken = strings.TrimSpace(idToken)
	if idToken == "" {
		return nil, fmt.Errorf("mistral-vibe: id_token is required for workspace discovery")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if preferredWorkspaceID == "" {
		preferredWorkspaceID = strings.TrimSpace(os.Getenv(EnvWorkspaceID))
	}

	baseOrigin := strings.TrimRight(a.oidcConfig.Audience, "/")
	if baseOrigin == "" {
		baseOrigin = DefaultAudience
	}
	endpointBase := baseOrigin + "/v1/users/me/workspaces"

	for page := 0; page < maxWorkspacePages; page++ {
		pageURL := fmt.Sprintf("%s?limit=%d&offset=%d", endpointBase, workspacePageSize, page*workspacePageSize)
		req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if errReq != nil {
			return nil, fmt.Errorf("mistral-vibe: create workspace discovery request: %w", errReq)
		}
		req.Header.Set("Authorization", "Bearer "+idToken)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", DefaultUserAgent)

		resp, errDo := a.httpClient.Do(req)
		if errDo != nil {
			return nil, fmt.Errorf("mistral-vibe: workspace discovery failed: %w", errDo)
		}
		body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe workspace discovery: close body error: %v", errClose)
		}
		if errRead != nil {
			return nil, fmt.Errorf("mistral-vibe: read workspace discovery response: %w", errRead)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("mistral-vibe: ID token rejected during workspace discovery (status 401)")
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("mistral-vibe: workspace discovery failed (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var payload struct {
			Workspaces []struct {
				ID             string `json:"id"`
				OrganizationID string `json:"organization_id"`
				Name           string `json:"name"`
			} `json:"workspaces"`
		}
		if errUnmarshal := json.Unmarshal(body, &payload); errUnmarshal != nil {
			return nil, fmt.Errorf("mistral-vibe: parse workspace discovery response: %w", errUnmarshal)
		}
		for _, ws := range payload.Workspaces {
			if strings.TrimSpace(ws.OrganizationID) == "" {
				continue
			}
			if preferredWorkspaceID == "" || ws.ID == preferredWorkspaceID {
				return &Tenant{
					OrganizationID: strings.TrimSpace(ws.OrganizationID),
					WorkspaceID:    strings.TrimSpace(ws.ID),
				}, nil
			}
		}
		if len(payload.Workspaces) < workspacePageSize {
			break
		}
	}
	return nil, fmt.Errorf("mistral-vibe: no accessible workspace found for OIDC session")
}

// FetchUserInfo retrieves basic user profile details from the OIDC UserInfo endpoint.
func (a *MistralVibeAuth) FetchUserInfo(ctx context.Context, meta *OIDCMetadata, accessToken string) (*UserInfo, error) {
	if a == nil {
		return nil, fmt.Errorf("mistral-vibe: auth client is nil")
	}
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return nil, fmt.Errorf("mistral-vibe: access token is required for userinfo")
	}
	endpoint := DefaultUserInfoEndpoint
	if meta != nil && strings.TrimSpace(meta.UserInfoEndpoint) != "" {
		endpoint = strings.TrimSpace(meta.UserInfoEndpoint)
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if errReq != nil {
		return nil, errReq
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, errDo := a.httpClient.Do(req)
	if errDo != nil {
		return nil, errDo
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe userinfo: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, errRead
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mistral-vibe: userinfo request failed (status %d)", resp.StatusCode)
	}
	var info UserInfo
	if errUnmarshal := json.Unmarshal(body, &info); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	return &info, nil
}

// LocalImportResult holds credentials imported from a local Mistral Vibe installation.
type LocalImportResult struct {
	AuthMode       string
	TokenResponse  *TokenResponse
	Issuer         string
	ClientID       string
	Audience       string
	Subject        string
	Email          string
	OrganizationID string
	WorkspaceID    string
	ExpiresAt      time.Time
	IDTokenExp     time.Time
	APIKey         string
	Source         string
}

// ResolveVibeHome returns the Mistral Vibe home directory ($VIBE_HOME or ~/.vibe).
func ResolveVibeHome() string {
	if envHome := strings.TrimSpace(os.Getenv(EnvVibeHome)); envHome != "" {
		return envHome
	}
	homeDir, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(homeDir) == "" {
		return ""
	}
	return filepath.Join(homeDir, ".vibe")
}

// ImportLocalCredentials inspects a local Mistral Vibe home directory (and MISTRAL_API_KEY)
// to import either an OIDC file-store session ($VIBE_HOME/oidc_tokens.json) or an API key
// ($VIBE_HOME/.env or MISTRAL_API_KEY).
func ImportLocalCredentials(vibeHome string) (*LocalImportResult, error) {
	if strings.TrimSpace(vibeHome) == "" {
		vibeHome = ResolveVibeHome()
	}

	if vibeHome != "" {
		oidcFile := filepath.Join(vibeHome, "oidc_tokens.json")
		if imported, errOIDC := importLocalOIDCFile(oidcFile); errOIDC == nil && imported != nil {
			return imported, nil
		}

		envFile := filepath.Join(vibeHome, ".env")
		if envMap, errEnv := godotenv.Read(envFile); errEnv == nil {
			if apiKey := strings.TrimSpace(envMap[EnvMistralAPIKey]); apiKey != "" {
				return &LocalImportResult{
					AuthMode: AuthModeAPIKey,
					APIKey:   apiKey,
					Source:   envFile,
				}, nil
			}
		}
	}

	if apiKey := strings.TrimSpace(os.Getenv(EnvMistralAPIKey)); apiKey != "" {
		return &LocalImportResult{
			AuthMode: AuthModeAPIKey,
			APIKey:   apiKey,
			Source:   "environment variable " + EnvMistralAPIKey,
		}, nil
	}

	return nil, fmt.Errorf("mistral-vibe: no local credentials found in %q or %s", vibeHome, EnvMistralAPIKey)
}

func importLocalOIDCFile(path string) (*LocalImportResult, error) {
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		return nil, errRead
	}
	var storeFile struct {
		Version int               `json:"version"`
		Entries map[string]string `json:"entries"`
	}
	if errUnmarshal := json.Unmarshal(raw, &storeFile); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	if storeFile.Version != 1 || len(storeFile.Entries) == 0 {
		return nil, fmt.Errorf("mistral-vibe: unsupported or empty oidc_tokens.json")
	}

	entryKeys := []string{
		"cli-oidc:v1:tokens",
		"cli-oidc:v1:tokens:fallback",
		"cli-oidc:v1:tokens:overflow",
	}
	var rawEntry string
	for _, key := range entryKeys {
		if candidate := strings.TrimSpace(storeFile.Entries[key]); candidate != "" {
			rawEntry = candidate
			break
		}
	}
	if rawEntry == "" {
		return nil, fmt.Errorf("mistral-vibe: no CLI OIDC entry in %s", path)
	}

	var stored struct {
		Issuer           string  `json:"issuer"`
		ClientID         string  `json:"client_id"`
		Audience         string  `json:"audience"`
		Subject          string  `json:"subject"`
		AccessToken      string  `json:"access_token"`
		RefreshToken     string  `json:"refresh_token"`
		IDToken          string  `json:"id_token"`
		ExpiresAt        float64 `json:"expires_at"`
		IDTokenExpiresAt float64 `json:"id_token_expires_at"`
		Tenant           *struct {
			OrganizationID string `json:"organization_id"`
			WorkspaceID    string `json:"workspace_id"`
		} `json:"tenant"`
	}
	if errUnmarshal := json.Unmarshal([]byte(rawEntry), &stored); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	if strings.TrimSpace(stored.IDToken) == "" && strings.TrimSpace(stored.RefreshToken) == "" {
		return nil, fmt.Errorf("mistral-vibe: OIDC token entry missing id_token and refresh_token")
	}

	res := &LocalImportResult{
		AuthMode: AuthModeOIDC,
		TokenResponse: &TokenResponse{
			AccessToken:  stored.AccessToken,
			RefreshToken: stored.RefreshToken,
			IDToken:      stored.IDToken,
			TokenType:    "Bearer",
		},
		Issuer:   strings.TrimSpace(stored.Issuer),
		ClientID: strings.TrimSpace(stored.ClientID),
		Audience: strings.TrimSpace(stored.Audience),
		Subject:  strings.TrimSpace(stored.Subject),
		Source:   path,
	}
	if stored.ExpiresAt > 0 {
		res.ExpiresAt = time.Unix(int64(stored.ExpiresAt), 0).UTC()
	}
	if stored.IDTokenExpiresAt > 0 {
		res.IDTokenExp = time.Unix(int64(stored.IDTokenExpiresAt), 0).UTC()
	}
	if stored.Tenant != nil {
		res.OrganizationID = strings.TrimSpace(stored.Tenant.OrganizationID)
		res.WorkspaceID = strings.TrimSpace(stored.Tenant.WorkspaceID)
	}
	if claims, errClaims := ParseIDTokenClaims(stored.IDToken); errClaims == nil && claims != nil {
		if res.Subject == "" {
			res.Subject = claims.Subject
		}
		res.Email = claims.Email
		if res.IDTokenExp.IsZero() && !claims.ExpiresAt.IsZero() {
			res.IDTokenExp = claims.ExpiresAt
		}
	}
	return res, nil
}

func parseRetryAfter(header string) time.Duration {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return 0
	}
	seconds, errParse := strconv.ParseFloat(trimmed, 64)
	if errParse != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds <= 0 {
		return 0
	}
	d := time.Duration(seconds * float64(time.Second))
	if d < minDevicePollInterval {
		return minDevicePollInterval
	}
	if d > maxRetryAfter {
		return maxRetryAfter
	}
	return d
}
