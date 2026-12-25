package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/browser"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// MistralVibeDefaultCallbackPort is the default loopback callback port for Mistral Vibe OIDC.
const MistralVibeDefaultCallbackPort = mistralvibe.CallbackPort

var mistralVibeRefreshLead = 5 * time.Minute

// MistralVibeAuthenticator implements OIDC browser PKCE and RFC 8628 device flow login for Mistral Vibe.
type MistralVibeAuthenticator struct {
	DeviceFlow bool
}

// NewMistralVibeAuthenticator constructs the default Mistral Vibe authenticator (browser PKCE flow).
func NewMistralVibeAuthenticator() Authenticator {
	return &MistralVibeAuthenticator{}
}

// NewMistralVibeDeviceAuthenticator constructs a Mistral Vibe authenticator using RFC 8628 device flow.
func NewMistralVibeDeviceAuthenticator() Authenticator {
	return &MistralVibeAuthenticator{DeviceFlow: true}
}

// Provider returns the provider key for Mistral Vibe.
func (MistralVibeAuthenticator) Provider() string {
	return constant.MistralVibe
}

// RefreshLead instructs the manager to refresh Mistral Vibe OIDC tokens before expiry.
func (MistralVibeAuthenticator) RefreshLead() *time.Duration {
	return &mistralVibeRefreshLead
}

// Login runs either the browser PKCE OIDC flow (with automatic fallback to device flow on bind error)
// or the RFC 8628 device flow when DeviceFlow is enabled or requested via opts.Metadata["flow"]=="device".
func (a MistralVibeAuthenticator) Login(ctx context.Context, cfg *config.Config, opts *LoginOptions) (*coreauth.Auth, error) {
	if cfg == nil {
		return nil, fmt.Errorf("cliproxy auth: configuration is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts == nil {
		opts = &LoginOptions{}
	}

	effectiveCfg := *cfg
	if strings.TrimSpace(opts.ProxyURL) != "" {
		effectiveCfg.ProxyURL = strings.TrimSpace(opts.ProxyURL)
	}
	authSvc := mistralvibe.NewMistralVibeAuth(&effectiveCfg, nil)

	useDeviceFlow := a.DeviceFlow
	if !useDeviceFlow && opts.Metadata != nil && strings.EqualFold(strings.TrimSpace(opts.Metadata["flow"]), "device") {
		useDeviceFlow = true
	}

	meta, errDisc := authSvc.Discover(ctx)
	if errDisc != nil {
		return nil, errDisc
	}
	if useDeviceFlow {
		return a.loginDevice(ctx, authSvc, meta, opts)
	}
	return a.loginBrowser(ctx, authSvc, meta, opts)
}

func (a MistralVibeAuthenticator) loginDevice(ctx context.Context, authSvc *mistralvibe.MistralVibeAuth, meta *mistralvibe.OIDCMetadata, opts *LoginOptions) (*coreauth.Auth, error) {
	fmt.Println("Starting Mistral Vibe device authentication...")
	deviceAuth, errDev := authSvc.RequestDeviceCode(ctx, meta)
	if errDev != nil {
		return nil, errDev
	}

	verificationURL := strings.TrimSpace(deviceAuth.VerificationURIComplete)
	if verificationURL == "" {
		verificationURL = strings.TrimSpace(deviceAuth.VerificationURI)
	}
	fmt.Printf("\nTo authenticate with Mistral Vibe, please visit:\n%s\n\n", verificationURL)
	if strings.TrimSpace(deviceAuth.UserCode) != "" {
		fmt.Printf("User code: %s\n\n", deviceAuth.UserCode)
	}
	if !opts.NoBrowser && browser.IsAvailable() {
		if errOpen := browser.OpenURL(verificationURL); errOpen != nil {
			log.Warnf("Failed to open browser automatically: %v", errOpen)
		} else {
			fmt.Println("Browser opened automatically.")
		}
	}
	fmt.Println("Waiting for Mistral Vibe device authorization...")
	if deviceAuth.ExpiresIn > 0 {
		fmt.Printf("(This will timeout in %d seconds if not authorized)\n", int(deviceAuth.ExpiresIn))
	}

	tokenResp, errPoll := authSvc.PollForToken(ctx, meta, deviceAuth)
	if errPoll != nil {
		return nil, errPoll
	}
	return FinalizeMistralVibeOIDCLogin(ctx, authSvc, meta, tokenResp)
}

func (a MistralVibeAuthenticator) loginBrowser(ctx context.Context, authSvc *mistralvibe.MistralVibeAuth, meta *mistralvibe.OIDCMetadata, opts *LoginOptions) (*coreauth.Auth, error) {
	callbackPort := mistralvibe.CallbackPort
	if opts.CallbackPort > 0 {
		callbackPort = opts.CallbackPort
	}

	state, errState := misc.GenerateRandomState()
	if errState != nil {
		return nil, fmt.Errorf("mistral-vibe: failed to generate state: %w", errState)
	}
	nonce, errNonce := mistralvibe.GenerateNonce()
	if errNonce != nil {
		return nil, fmt.Errorf("mistral-vibe: failed to generate nonce: %w", errNonce)
	}
	pkceCodes, errPKCE := mistralvibe.GeneratePKCECodes()
	if errPKCE != nil {
		return nil, fmt.Errorf("mistral-vibe: failed to generate PKCE codes: %w", errPKCE)
	}

	srv, actualPort, cbChan, errServer := startMistralVibeCallbackServer(callbackPort, state)
	if errServer != nil {
		if meta != nil && strings.TrimSpace(meta.DeviceAuthorizationEndpoint) != "" {
			log.Warnf("mistral-vibe: loopback callback port %d unavailable (%v); falling back to device sign-in", callbackPort, errServer)
			return a.loginDevice(ctx, authSvc, meta, opts)
		}
		return nil, fmt.Errorf("mistral-vibe: failed to start callback server: %w", errServer)
	}
	defer closeMistralVibeCallbackServer(srv)

	redirectURI := fmt.Sprintf("http://127.0.0.1:%d%s", actualPort, mistralvibe.CallbackPath)
	authURL, errURL := authSvc.BuildAuthorizationURL(meta, redirectURI, pkceCodes.CodeChallenge, state, nonce)
	if errURL != nil {
		return nil, errURL
	}

	if !opts.NoBrowser {
		fmt.Println("Opening browser for Mistral Vibe authentication...")
		if !browser.IsAvailable() {
			log.Warn("No browser available; please open the URL manually")
			util.PrintSSHTunnelInstructions(actualPort)
			fmt.Printf("Visit the following URL to continue authentication:\n%s\n", authURL)
		} else if errOpen := browser.OpenURL(authURL); errOpen != nil {
			log.Warnf("Failed to open browser automatically: %v", errOpen)
			util.PrintSSHTunnelInstructions(actualPort)
			fmt.Printf("Visit the following URL to continue authentication:\n%s\n", authURL)
		}
	} else {
		util.PrintSSHTunnelInstructions(actualPort)
		fmt.Printf("Visit the following URL to continue authentication:\n%s\n", authURL)
	}

	fmt.Println("Waiting for Mistral Vibe authentication callback...")

	var cbRes callbackResult
	timeoutTimer := time.NewTimer(mistralvibe.SignInTimeout)
	defer timeoutTimer.Stop()

	var manualPromptTimer *time.Timer
	var manualPromptC <-chan time.Time
	if opts.Prompt != nil {
		manualPromptTimer = time.NewTimer(15 * time.Second)
		manualPromptC = manualPromptTimer.C
		defer manualPromptTimer.Stop()
	}

	var manualInputCh <-chan string
	var manualInputErrCh <-chan error

waitForCallback:
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-cbChan:
			cbRes = res
			break waitForCallback
		case <-manualPromptC:
			manualPromptC = nil
			if manualPromptTimer != nil {
				manualPromptTimer.Stop()
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case res := <-cbChan:
				cbRes = res
				break waitForCallback
			default:
			}
			manualInputCh, manualInputErrCh = misc.AsyncPrompt(opts.Prompt, "Paste the Mistral Vibe callback URL (or press Enter to keep waiting): ")
			continue
		case input := <-manualInputCh:
			manualInputCh = nil
			manualInputErrCh = nil
			parsed, errParse := misc.ParseOAuthCallback(input)
			if errParse != nil {
				return nil, errParse
			}
			if parsed == nil {
				continue
			}
			cbRes = callbackResult{
				Code:  parsed.Code,
				State: parsed.State,
				Error: parsed.Error,
			}
			break waitForCallback
		case errManual := <-manualInputErrCh:
			return nil, errManual
		case <-timeoutTimer.C:
			return nil, fmt.Errorf("mistral-vibe: authentication timed out")
		}
	}

	if cbRes.Error != "" {
		return nil, fmt.Errorf("mistral-vibe: authentication denied (%s)", cbRes.Error)
	}
	if cbRes.State != "" && cbRes.State != state {
		return nil, fmt.Errorf("mistral-vibe: invalid OAuth state")
	}
	if cbRes.Code == "" {
		return nil, fmt.Errorf("mistral-vibe: missing authorization code")
	}

	closeMistralVibeCallbackServer(srv)

	tokenResp, errExchange := authSvc.ExchangeCodeForTokens(ctx, meta, cbRes.Code, redirectURI, pkceCodes.CodeVerifier)
	if errExchange != nil {
		return nil, errExchange
	}
	return FinalizeMistralVibeOIDCLogin(ctx, authSvc, meta, tokenResp)
}

// FinalizeMistralVibeOIDCLogin enriches an OIDC token response with user identity
// and tenant workspace headers and constructs a persistable Auth record.
func FinalizeMistralVibeOIDCLogin(ctx context.Context, authSvc *mistralvibe.MistralVibeAuth, meta *mistralvibe.OIDCMetadata, tokenResp *mistralvibe.TokenResponse) (*coreauth.Auth, error) {
	if tokenResp == nil {
		return nil, fmt.Errorf("mistral-vibe: token response is nil")
	}
	if strings.TrimSpace(tokenResp.IDToken) == "" {
		return nil, fmt.Errorf("mistral-vibe: OIDC token response did not include an id_token")
	}
	var subject, email string
	var idTokenExp time.Time
	if claims, errClaims := mistralvibe.ParseIDTokenClaims(tokenResp.IDToken); errClaims == nil && claims != nil {
		subject = claims.Subject
		email = claims.Email
		idTokenExp = claims.ExpiresAt
	}
	if email == "" && authSvc != nil && strings.TrimSpace(tokenResp.AccessToken) != "" {
		if info, errInfo := authSvc.FetchUserInfo(ctx, meta, tokenResp.AccessToken); errInfo == nil && info != nil {
			if strings.TrimSpace(info.Email) != "" {
				email = strings.TrimSpace(info.Email)
			}
			if subject == "" && strings.TrimSpace(info.Sub) != "" {
				subject = strings.TrimSpace(info.Sub)
			}
		}
	}

	var tenant *mistralvibe.Tenant
	if authSvc != nil {
		discovered, errTenant := authSvc.DiscoverWorkspace(ctx, tokenResp.IDToken, "")
		if errTenant != nil {
			log.WithError(errTenant).Warn("mistral-vibe: workspace discovery failed during sign-in; will retry lazily on request")
		} else {
			tenant = discovered
		}
	}

	oidcCfg := mistralvibe.ResolveOIDCConfig()
	if authSvc != nil {
		oidcCfg = authSvc.Config()
	}
	return BuildMistralVibeOIDCAuth(tokenResp, oidcCfg, subject, email, idTokenExp, tenant), nil
}

// BuildMistralVibeOIDCAuth constructs a persistable OIDC Auth record for Mistral Vibe.
func BuildMistralVibeOIDCAuth(tokenResp *mistralvibe.TokenResponse, oidcCfg mistralvibe.OIDCConfig, subject, email string, idTokenExp time.Time, tenant *mistralvibe.Tenant) *coreauth.Auth {
	if tokenResp == nil {
		return nil
	}
	now := time.Now().UTC()
	accessExp := now.Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	effectiveExp := accessExp
	if !idTokenExp.IsZero() && (effectiveExp.IsZero() || idTokenExp.Before(effectiveExp)) {
		effectiveExp = idTokenExp
	}
	expiredStr := effectiveExp.Format(time.RFC3339)
	idTokenExpiredStr := ""
	if !idTokenExp.IsZero() {
		idTokenExpiredStr = idTokenExp.UTC().Format(time.RFC3339)
	}
	lastRefresh := now.Format(time.RFC3339)

	orgID := ""
	wsID := ""
	if tenant != nil {
		orgID = strings.TrimSpace(tenant.OrganizationID)
		wsID = strings.TrimSpace(tenant.WorkspaceID)
	}
	if oidcCfg.Issuer == "" {
		oidcCfg.Issuer = mistralvibe.DefaultIssuer
	}
	if oidcCfg.ClientID == "" && oidcCfg.Issuer == mistralvibe.DefaultIssuer {
		oidcCfg.ClientID = mistralvibe.DefaultClientID
	}
	if oidcCfg.Audience == "" && oidcCfg.Issuer == mistralvibe.DefaultIssuer {
		oidcCfg.Audience = mistralvibe.DefaultAudience
	}
	if oidcCfg.APIBaseURL == "" {
		oidcCfg.APIBaseURL = mistralvibe.DefaultAPIBaseURL
	}

	fileName := mistralvibe.CredentialFileName(email, subject, orgID, wsID)
	label := strings.TrimSpace(email)
	if label == "" {
		label = strings.TrimSpace(subject)
	}
	if label == "" {
		label = constant.MistralVibe
	}

	storage := &mistralvibe.TokenStorage{
		Type:           constant.MistralVibe,
		AuthMode:       mistralvibe.AuthModeOIDC,
		IDToken:        tokenResp.IDToken,
		AccessToken:    tokenResp.AccessToken,
		RefreshToken:   tokenResp.RefreshToken,
		TokenType:      tokenResp.TokenType,
		Scope:          tokenResp.Scope,
		Issuer:         oidcCfg.Issuer,
		ClientID:       oidcCfg.ClientID,
		Audience:       oidcCfg.Audience,
		BaseURL:        oidcCfg.APIBaseURL,
		Subject:        subject,
		Email:          email,
		OrganizationID: orgID,
		WorkspaceID:    wsID,
		Expired:        expiredStr,
		IDTokenExpired: idTokenExpiredStr,
		LastRefresh:    lastRefresh,
	}

	metadata := map[string]any{
		"type":          constant.MistralVibe,
		"auth_mode":     mistralvibe.AuthModeOIDC,
		"id_token":      tokenResp.IDToken,
		"access_token":  tokenResp.AccessToken,
		"refresh_token": tokenResp.RefreshToken,
		"token_type":    tokenResp.TokenType,
		"issuer":        oidcCfg.Issuer,
		"client_id":     oidcCfg.ClientID,
		"audience":      oidcCfg.Audience,
		"base_url":      oidcCfg.APIBaseURL,
		"expired":       expiredStr,
		"last_refresh":  lastRefresh,
		"timestamp":     now.UnixMilli(),
	}
	if idTokenExpiredStr != "" {
		metadata["id_token_expired"] = idTokenExpiredStr
	}
	if tokenResp.Scope != "" {
		metadata["scope"] = tokenResp.Scope
	}
	if subject != "" {
		metadata["subject"] = subject
	}
	if email != "" {
		metadata["email"] = email
	}
	if orgID != "" {
		metadata["organization_id"] = orgID
	}
	if wsID != "" {
		metadata["workspace_id"] = wsID
	}

	attrs := map[string]string{
		"auth_kind": "oauth",
		"auth_mode": mistralvibe.AuthModeOIDC,
		"base_url":  oidcCfg.APIBaseURL,
	}
	if email != "" {
		attrs["email"] = email
	}
	if subject != "" {
		attrs["subject"] = subject
	}
	if orgID != "" {
		attrs["organization_id"] = orgID
	}
	if wsID != "" {
		attrs["workspace_id"] = wsID
	}

	return &coreauth.Auth{
		ID:         fileName,
		Provider:   constant.MistralVibe,
		FileName:   fileName,
		Label:      label,
		Storage:    storage,
		Metadata:   metadata,
		Attributes: attrs,
	}
}

// BuildMistralVibeAPIKeyAuth constructs a persistable API-key Auth record for Mistral Vibe.
func BuildMistralVibeAPIKeyAuth(apiKey, label, baseURL string) *coreauth.Auth {
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = mistralvibe.DefaultAPIBaseURL
	}
	fileName := mistralvibe.APIKeyCredentialFileName(label, apiKey)
	displayLabel := strings.TrimSpace(label)
	if displayLabel == "" {
		displayLabel = "Mistral Vibe API Key"
	}

	storage := &mistralvibe.TokenStorage{
		Type:     constant.MistralVibe,
		AuthMode: mistralvibe.AuthModeAPIKey,
		APIKey:   apiKey,
		BaseURL:  baseURL,
	}
	metadata := map[string]any{
		"type":      constant.MistralVibe,
		"auth_mode": mistralvibe.AuthModeAPIKey,
		"api_key":   apiKey,
		"base_url":  baseURL,
		"auth_kind": "apikey",
	}
	attrs := map[string]string{
		"auth_kind": "apikey",
		"auth_mode": mistralvibe.AuthModeAPIKey,
		"api_key":   apiKey,
		"base_url":  baseURL,
	}
	return &coreauth.Auth{
		ID:         fileName,
		Provider:   constant.MistralVibe,
		FileName:   fileName,
		Label:      displayLabel,
		Storage:    storage,
		Metadata:   metadata,
		Attributes: attrs,
	}
}

// MistralVibeRefreshToken returns the stored OIDC refresh token from metadata or storage.
func MistralVibeRefreshToken(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if token, ok := auth.Metadata["refresh_token"].(string); ok && strings.TrimSpace(token) != "" {
			return strings.TrimSpace(token)
		}
	}
	if ts, ok := auth.Storage.(*mistralvibe.TokenStorage); ok && ts != nil {
		return strings.TrimSpace(ts.RefreshToken)
	}
	return ""
}

// RefreshMistralVibe rotates a Mistral Vibe OIDC refresh token and updates both id_token and access_token.
func RefreshMistralVibe(ctx context.Context, cfg *config.Config, auth *coreauth.Auth, httpClient *http.Client) (*coreauth.Auth, error) {
	if auth == nil {
		return nil, errors.New("mistral-vibe: missing credential")
	}
	if strings.EqualFold(grantString(auth.Metadata, "auth_mode"), mistralvibe.AuthModeAPIKey) ||
		(MistralVibeRefreshToken(auth) == "" && grantString(auth.Metadata, "api_key") != "") {
		return auth.Clone(), nil
	}
	refreshToken := MistralVibeRefreshToken(auth)
	if refreshToken == "" {
		return nil, errors.New("mistral-vibe: missing refresh token")
	}

	oidcCfg := mistralvibe.ResolveOIDCConfig()
	if v := grantString(auth.Metadata, "issuer"); v != "" {
		oidcCfg.Issuer = strings.TrimRight(v, "/")
	}
	if v := grantString(auth.Metadata, "client_id"); v != "" {
		oidcCfg.ClientID = v
	}
	if v := grantString(auth.Metadata, "audience"); v != "" {
		oidcCfg.Audience = strings.TrimRight(v, "/")
	}
	if v := grantString(auth.Metadata, "base_url"); v != "" {
		oidcCfg.APIBaseURL = strings.TrimRight(v, "/")
	}

	authSvc := mistralvibe.NewMistralVibeAuthWithConfig(cfg, httpClient, oidcCfg)
	tokenResp, errRefresh := authSvc.RefreshTokens(ctx, refreshToken)
	if errRefresh != nil {
		if errors.Is(errRefresh, mistralvibe.ErrInvalidGrant) {
			return nil, &coreauth.Error{
				Code:       "invalid_grant",
				HTTPStatus: http.StatusUnauthorized,
				Message:    "mistral-vibe refresh token rejected; sign-in required",
			}
		}
		return nil, errRefresh
	}

	updated := auth.Clone()
	if updated.Metadata == nil {
		updated.Metadata = make(map[string]any)
	}
	if updated.Attributes == nil {
		updated.Attributes = make(map[string]string)
	}

	now := time.Now().UTC()
	nextRefresh := refreshToken
	if strings.TrimSpace(tokenResp.RefreshToken) != "" {
		nextRefresh = strings.TrimSpace(tokenResp.RefreshToken)
	}
	nextIDToken := strings.TrimSpace(tokenResp.IDToken)
	if nextIDToken == "" {
		nextIDToken = grantString(updated.Metadata, "id_token")
	}

	accessExp := now.Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	var idTokenExp time.Time
	subject := grantString(updated.Metadata, "subject")
	email := grantString(updated.Metadata, "email")
	if claims, errClaims := mistralvibe.ParseIDTokenClaims(nextIDToken); errClaims == nil && claims != nil {
		if !claims.ExpiresAt.IsZero() {
			idTokenExp = claims.ExpiresAt
		}
		if subject == "" && claims.Subject != "" {
			subject = claims.Subject
		}
		if email == "" && claims.Email != "" {
			email = claims.Email
		}
	}
	effectiveExp := accessExp
	if !idTokenExp.IsZero() && idTokenExp.Before(effectiveExp) {
		effectiveExp = idTokenExp
	}
	expiredStr := effectiveExp.Format(time.RFC3339)
	lastRefresh := now.Format(time.RFC3339)

	orgID := grantString(updated.Metadata, "organization_id")
	wsID := grantString(updated.Metadata, "workspace_id")
	if orgID == "" && nextIDToken != "" {
		if tenant, errTenant := authSvc.DiscoverWorkspace(ctx, nextIDToken, wsID); errTenant == nil && tenant != nil {
			orgID = tenant.OrganizationID
			wsID = tenant.WorkspaceID
		}
	}

	updated.Metadata["type"] = constant.MistralVibe
	updated.Metadata["auth_mode"] = mistralvibe.AuthModeOIDC
	updated.Metadata["access_token"] = tokenResp.AccessToken
	updated.Metadata["refresh_token"] = nextRefresh
	if nextIDToken != "" {
		updated.Metadata["id_token"] = nextIDToken
	}
	if tokenResp.TokenType != "" {
		updated.Metadata["token_type"] = tokenResp.TokenType
	}
	if tokenResp.Scope != "" {
		updated.Metadata["scope"] = tokenResp.Scope
	}
	updated.Metadata["expired"] = expiredStr
	updated.Metadata["last_refresh"] = lastRefresh
	updated.Metadata["timestamp"] = now.UnixMilli()
	if !idTokenExp.IsZero() {
		updated.Metadata["id_token_expired"] = idTokenExp.UTC().Format(time.RFC3339)
	}
	if subject != "" {
		updated.Metadata["subject"] = subject
		updated.Attributes["subject"] = subject
	}
	if email != "" {
		updated.Metadata["email"] = email
		updated.Attributes["email"] = email
	}
	if orgID != "" {
		updated.Metadata["organization_id"] = orgID
		updated.Attributes["organization_id"] = orgID
	}
	if wsID != "" {
		updated.Metadata["workspace_id"] = wsID
		updated.Attributes["workspace_id"] = wsID
	}

	if prevStorage, ok := updated.Storage.(*mistralvibe.TokenStorage); ok && prevStorage != nil {
		nextStorage := *prevStorage
		nextStorage.AccessToken = tokenResp.AccessToken
		nextStorage.RefreshToken = nextRefresh
		if nextIDToken != "" {
			nextStorage.IDToken = nextIDToken
		}
		if tokenResp.TokenType != "" {
			nextStorage.TokenType = tokenResp.TokenType
		}
		if tokenResp.Scope != "" {
			nextStorage.Scope = tokenResp.Scope
		}
		nextStorage.Expired = expiredStr
		if !idTokenExp.IsZero() {
			nextStorage.IDTokenExpired = idTokenExp.UTC().Format(time.RFC3339)
		}
		nextStorage.LastRefresh = lastRefresh
		if subject != "" {
			nextStorage.Subject = subject
		}
		if email != "" {
			nextStorage.Email = email
		}
		if orgID != "" {
			nextStorage.OrganizationID = orgID
		}
		if wsID != "" {
			nextStorage.WorkspaceID = wsID
		}
		nextStorage.SetMetadata(updated.Metadata)
		updated.Storage = &nextStorage
	}

	updated.LastRefreshedAt = now
	updated.UpdatedAt = now
	return updated, nil
}

func startMistralVibeCallbackServer(port int, expectedState string) (*http.Server, int, <-chan callbackResult, error) {
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	listener, errListen := net.Listen("tcp4", addr)
	if errListen != nil {
		return nil, 0, nil, errListen
	}
	actualPort := listener.Addr().(*net.TCPAddr).Port
	resultCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc(mistralvibe.CallbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		res := callbackResult{
			Code:  strings.TrimSpace(q.Get("code")),
			Error: strings.TrimSpace(q.Get("error")),
			State: strings.TrimSpace(q.Get("state")),
		}
		if res.Error == "" {
			res.Error = strings.TrimSpace(q.Get("error_description"))
		}
		if r.Method != http.MethodGet || res.State != expectedState {
			http.Error(w, "Invalid OAuth callback", http.StatusBadRequest)
			return
		}
		body := "<h1>Login failed</h1><p>Please check the CLI output.</p>"
		if res.Code != "" && res.Error == "" {
			body = "<h1>Mistral Vibe login successful</h1><p>You can close this window and return to CLIProxyAPI.</p>"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write([]byte(body))
		_ = http.NewResponseController(w).Flush()
		select {
		case resultCh <- res:
		default:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		if errServe := srv.Serve(listener); errServe != nil && !errors.Is(errServe, http.ErrServerClosed) {
			log.Warnf("mistral-vibe callback server error: %v", errServe)
		}
	}()
	return srv, actualPort, resultCh, nil
}

func closeMistralVibeCallbackServer(srv *http.Server) {
	if srv == nil {
		return
	}
	if errClose := srv.Close(); errClose != nil && !errors.Is(errClose, http.ErrServerClosed) {
		log.Warnf("mistral-vibe callback server close error: %v", errClose)
	}
}
