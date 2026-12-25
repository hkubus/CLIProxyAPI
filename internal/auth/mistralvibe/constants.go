// Package mistralvibe provides OIDC and API key authentication, token storage,
// and tenant discovery for Mistral Vibe.
package mistralvibe

import "time"

const (
	// ProviderID is the canonical provider identifier for Mistral Vibe.
	ProviderID = "mistral-vibe"

	// DefaultIssuer is Mistral's SaaS OIDC issuer used by Mistral Vibe CLI.
	DefaultIssuer = "https://auth.mistral.ai"

	// DefaultClientID is the dedicated public OIDC client registration for Mistral Vibe CLI.
	DefaultClientID = "829da7e7-628f-4795-829a-8cca609c76d4"

	// DefaultAudience is the primary Mistral API audience for Vibe OIDC tokens.
	DefaultAudience = "https://api.mistral.ai"

	// DefaultAPIBaseURL is the default Mistral chat completions API base URL.
	DefaultAPIBaseURL = "https://api.mistral.ai/v1"

	// DefaultAuthorizationEndpoint is Mistral's OIDC authorization endpoint.
	DefaultAuthorizationEndpoint = "https://auth.mistral.ai/oauth2/auth"

	// DefaultTokenEndpoint is Mistral's OIDC token endpoint.
	DefaultTokenEndpoint = "https://auth.mistral.ai/oauth2/token"

	// DefaultDeviceAuthorizationEndpoint is Mistral's RFC 8628 device authorization endpoint.
	DefaultDeviceAuthorizationEndpoint = "https://auth.mistral.ai/oauth2/device/auth"

	// DefaultUserInfoEndpoint is Mistral's OIDC UserInfo endpoint.
	DefaultUserInfoEndpoint = "https://auth.mistral.ai/userinfo"

	// DefaultScope is the OIDC scope requested by Mistral Vibe CLI.
	DefaultScope = "openid offline_access email profile"

	// CallbackPort is the default loopback callback port registered for Mistral Vibe CLI OIDC.
	CallbackPort = 8766

	// CallbackPath is the loopback callback path registered for Mistral Vibe CLI OIDC.
	CallbackPath = "/callback"

	// DefaultRedirectURI is the default loopback redirect URI registered for Mistral Vibe CLI OIDC.
	DefaultRedirectURI = "http://127.0.0.1:8766/callback"

	// DefaultUserAgent is the User-Agent header used for Mistral Vibe requests.
	DefaultUserAgent = "Mistral-Vibe/3.2.9"

	// HeaderOrganizationID is the tenant header naming the Mistral organization for OIDC ID tokens.
	HeaderOrganizationID = "x-external-organization-id"

	// HeaderWorkspaceID is the optional tenant header naming the Mistral workspace for OIDC ID tokens.
	HeaderWorkspaceID = "x-external-workspace-id"

	// AuthModeOIDC indicates OIDC ID-token authentication with tenant headers.
	AuthModeOIDC = "oidc"

	// AuthModeAPIKey indicates direct Mistral API key authentication.
	AuthModeAPIKey = "api_key"

	// SignInTimeout is the maximum time to wait for interactive sign-in completion.
	SignInTimeout = 5 * time.Minute

	// DeviceSignInMaxTimeout caps RFC 8628 device flow waiting time.
	DeviceSignInMaxTimeout = 30 * time.Minute

	// TokenTimeout is the HTTP timeout for credential acquisition and refresh calls.
	TokenTimeout = 30 * time.Second

	// MaxResponseBytes caps OAuth and tenant discovery response bodies.
	MaxResponseBytes = 1 << 20

	// DeviceCodeGrantType is the RFC 8628 device code grant type.
	DeviceCodeGrantType = "urn:ietf:params:oauth:grant-type:device_code"

	// EnvIssuer overrides the OIDC issuer URL (matches Mistral Vibe CLI).
	EnvIssuer = "VIBE_CLI_OIDC_ISSUER"

	// EnvClientID overrides the OIDC client ID (matches Mistral Vibe CLI).
	EnvClientID = "VIBE_CLI_OIDC_CLIENT_ID"

	// EnvAudience overrides the OIDC audience URL (matches Mistral Vibe CLI).
	EnvAudience = "VIBE_CLI_OIDC_AUDIENCE"

	// EnvScope overrides the OIDC scope string (matches Mistral Vibe CLI).
	EnvScope = "VIBE_CLI_OIDC_SCOPE"

	// EnvOrganizationID overrides the discovered organization ID (matches Mistral Vibe CLI).
	EnvOrganizationID = "VIBE_CLI_OIDC_ORGANIZATION_ID"

	// EnvWorkspaceID overrides the discovered workspace ID (matches Mistral Vibe CLI).
	EnvWorkspaceID = "VIBE_CLI_OIDC_WORKSPACE_ID"

	// EnvVibeHome overrides the Mistral Vibe home directory (defaults to ~/.vibe).
	EnvVibeHome = "VIBE_HOME"

	// EnvMistralAPIKey is the standard Mistral API key environment variable.
	EnvMistralAPIKey = "MISTRAL_API_KEY"
)
