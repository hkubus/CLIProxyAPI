package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// DoMistralVibeLogin triggers the browser PKCE OIDC flow for Mistral Vibe and saves credentials.
func DoMistralVibeLogin(cfg *config.Config, options *LoginOptions) {
	doMistralVibeLogin(cfg, options, false)
}

// DoMistralVibeDeviceLogin triggers the RFC 8628 device flow for Mistral Vibe and saves credentials.
func DoMistralVibeDeviceLogin(cfg *config.Config, options *LoginOptions) {
	doMistralVibeLogin(cfg, options, true)
}

func doMistralVibeLogin(cfg *config.Config, options *LoginOptions, deviceFlow bool) {
	if options == nil {
		options = &LoginOptions{}
	}

	promptFn := options.Prompt
	if promptFn == nil {
		promptFn = defaultProjectPrompt()
	}

	metadata := map[string]string{}
	if deviceFlow {
		metadata["flow"] = "device"
	}

	manager := newAuthManager()
	authOpts := &sdkAuth.LoginOptions{
		NoBrowser:    options.NoBrowser,
		CallbackPort: options.CallbackPort,
		ProxyURL:     options.ProxyURL,
		Metadata:     metadata,
		Prompt:       promptFn,
	}

	record, savedPath, err := manager.Login(context.Background(), constant.MistralVibe, cfg, authOpts)
	if err != nil {
		log.Errorf("Mistral Vibe authentication failed: %v", err)
		return
	}

	if savedPath != "" {
		fmt.Printf("Authentication saved to %s\n", savedPath)
	}
	if record != nil && record.Label != "" {
		fmt.Printf("Authenticated as %s\n", record.Label)
	}
	fmt.Println("Mistral Vibe authentication successful!")
}

// DoMistralVibeImport imports an existing local Mistral Vibe OIDC session ($VIBE_HOME/oidc_tokens.json)
// or API key ($VIBE_HOME/.env or MISTRAL_API_KEY) into CLIProxyAPI's auth store.
func DoMistralVibeImport(cfg *config.Config, vibeHome string) {
	imported, errImport := mistralvibe.ImportLocalCredentials(vibeHome)
	if errImport != nil {
		log.Errorf("Mistral Vibe import failed: %v", errImport)
		return
	}

	var record *coreauth.Auth
	if imported.AuthMode == mistralvibe.AuthModeOIDC && imported.TokenResponse != nil {
		oidcCfg := mistralvibe.ResolveOIDCConfig()
		if imported.Issuer != "" {
			oidcCfg.Issuer = imported.Issuer
		}
		if imported.ClientID != "" {
			oidcCfg.ClientID = imported.ClientID
		}
		if imported.Audience != "" {
			oidcCfg.Audience = imported.Audience
		}
		var tenant *mistralvibe.Tenant
		if imported.OrganizationID != "" || imported.WorkspaceID != "" {
			tenant = &mistralvibe.Tenant{
				OrganizationID: imported.OrganizationID,
				WorkspaceID:    imported.WorkspaceID,
			}
		} else if strings.TrimSpace(imported.TokenResponse.IDToken) != "" {
			authSvc := mistralvibe.NewMistralVibeAuthWithConfig(cfg, nil, oidcCfg)
			if discovered, errTenant := authSvc.DiscoverWorkspace(context.Background(), imported.TokenResponse.IDToken, ""); errTenant == nil {
				tenant = discovered
			}
		}
		record = sdkAuth.BuildMistralVibeOIDCAuth(
			imported.TokenResponse,
			oidcCfg,
			imported.Subject,
			imported.Email,
			imported.IDTokenExp,
			tenant,
		)
	} else if imported.APIKey != "" {
		record = sdkAuth.BuildMistralVibeAPIKeyAuth(imported.APIKey, "imported", mistralvibe.DefaultAPIBaseURL)
	}
	if record == nil {
		log.Errorf("Mistral Vibe import failed: could not build credential record")
		return
	}

	store := sdkAuth.GetTokenStore()
	if setter, ok := store.(interface{ SetBaseDir(string) }); ok && cfg != nil && cfg.AuthDir != "" {
		setter.SetBaseDir(cfg.AuthDir)
	}
	savedPath, errSave := store.Save(context.Background(), record)
	if errSave != nil {
		log.Errorf("Failed to save imported Mistral Vibe credential: %v", errSave)
		return
	}
	fmt.Printf("Imported Mistral Vibe (%s) credential from %s\n", imported.AuthMode, imported.Source)
	if savedPath != "" {
		fmt.Printf("Authentication saved to %s\n", savedPath)
	}
}
