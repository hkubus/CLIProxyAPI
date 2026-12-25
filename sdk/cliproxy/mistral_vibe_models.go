package cliproxy

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

type mistralVibeCachedCatalog struct {
	credentialKey string
	models        []mistralvibe.CatalogModel
	fetchedAt     time.Time
}

const mistralVibeCatalogCacheTTL = 30 * time.Minute

var (
	mistralVibeProbeMu     sync.Mutex
	mistralVibeProbeActive = make(map[string]struct{})
	mistralVibeCatalogMu   sync.RWMutex
	mistralVibeCatalogs    = make(map[string]mistralVibeCachedCatalog)
)

func mistralVibeCredentialCacheKey(creds helps.MistralVibeCredentials) string {
	return creds.BaseURL + "|" + creds.AuthMode + "|" + creds.OrganizationID + "|" + creds.WorkspaceID
}

// cachedMistralVibeModels returns cached live-discovered models for auth if still fresh.
func cachedMistralVibeModels(a *coreauth.Auth) ([]*ModelInfo, bool) {
	if a == nil || strings.TrimSpace(a.ID) == "" {
		return nil, false
	}
	creds := helps.ResolveMistralVibeCredentials(a)
	key := mistralVibeCredentialCacheKey(creds)

	mistralVibeCatalogMu.RLock()
	entry, ok := mistralVibeCatalogs[a.ID]
	mistralVibeCatalogMu.RUnlock()
	if !ok || entry.credentialKey != key || len(entry.models) == 0 || time.Since(entry.fetchedAt) > mistralVibeCatalogCacheTTL {
		return nil, false
	}
	return convertMistralVibeCatalogModels(entry.models, registry.GetMistralVibeModels()), true
}

// asyncProbeMistralVibeModels fetches the account's live Mistral Vibe model catalog
// (/v1/model-catalog?surface=vibe-code + /v1/models) in the background so that both
// Mistral models and any third-party models available on that account appear in /v1/models.
func (s *Service) asyncProbeMistralVibeModels(ctx context.Context, a *coreauth.Auth, providerKey string, excluded []string, authKind string) {
	if s == nil || a == nil || strings.TrimSpace(a.ID) == "" || a.Disabled {
		return
	}
	if registry.LocalModelCatalogs() {
		return
	}
	creds := helps.ResolveMistralVibeCredentials(a)
	if strings.TrimSpace(creds.BearerToken) == "" {
		return
	}
	// Skip probing for placeholder/synthetic credentials used in unit tests without a real token.
	if creds.BaseURL == mistralvibe.DefaultAPIBaseURL && !looksLikeLiveMistralCredential(creds.BearerToken) {
		return
	}
	cacheKey := mistralVibeCredentialCacheKey(creds)
	mistralVibeCatalogMu.RLock()
	existing, hasCached := mistralVibeCatalogs[a.ID]
	mistralVibeCatalogMu.RUnlock()
	if hasCached && existing.credentialKey == cacheKey && time.Since(existing.fetchedAt) <= mistralVibeCatalogCacheTTL {
		return
	}

	authID := a.ID
	mistralVibeProbeMu.Lock()
	if _, running := mistralVibeProbeActive[authID]; running {
		mistralVibeProbeMu.Unlock()
		return
	}
	mistralVibeProbeActive[authID] = struct{}{}
	mistralVibeProbeMu.Unlock()

	authSnapshot := a.Clone()
	cfg := s.currentConfig()
	excludedCopy := append([]string(nil), excluded...)

	go func() {
		defer func() {
			mistralVibeProbeMu.Lock()
			delete(mistralVibeProbeActive, authID)
			mistralVibeProbeMu.Unlock()
		}()

		probeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if ctx != nil {
			go func() {
				select {
				case <-ctx.Done():
					cancel()
				case <-probeCtx.Done():
				}
			}()
		}

		httpClient := helps.NewProxyAwareHTTPClient(probeCtx, cfg, authSnapshot, 10*time.Second)
		discovered, errFetch := mistralvibe.FetchAvailableModels(
			probeCtx,
			httpClient,
			creds.BaseURL,
			creds.BearerToken,
			creds.AuthMode,
			creds.OrganizationID,
			creds.WorkspaceID,
		)
		if errFetch != nil || len(discovered) == 0 {
			if errFetch != nil {
				log.WithError(errFetch).Debugf("mistral-vibe live model catalog fetch failed for auth %s; keeping static catalog", authID)
			}
			return
		}

		mistralVibeCatalogMu.Lock()
		mistralVibeCatalogs[authID] = mistralVibeCachedCatalog{
			credentialKey: cacheKey,
			models:        discovered,
			fetchedAt:     time.Now(),
		}
		mistralVibeCatalogMu.Unlock()

		currentAuth := authSnapshot
		if s.coreManager != nil {
			liveAuth, okLive := s.coreManager.GetByID(authID)
			if !okLive || liveAuth == nil || liveAuth.Disabled {
				return
			}
			if liveAuth.CredentialVersion != authSnapshot.CredentialVersion {
				return
			}
			currentAuth = liveAuth.Clone()
		}
		latestCfg := s.currentConfig()
		latestAuthKind := currentAuth.AuthKind()
		latestExcluded := oauthExcludedModelsForConfig(latestCfg, providerKey, latestAuthKind)
		if currentAuth.Attributes != nil {
			if val, ok := currentAuth.Attributes["excluded_models"]; ok && strings.TrimSpace(val) != "" {
				latestExcluded = strings.Split(val, ",")
			}
		}
		if len(latestExcluded) == 0 && len(excludedCopy) > 0 && currentAuth == authSnapshot {
			latestExcluded = excludedCopy
		}

		models := convertMistralVibeCatalogModels(discovered, registry.GetMistralVibeModels())
		staticPluginModels := s.pluginModelsForProvider(providerKey)
		models = applyExcludedModels(models, latestExcluded)
		models = applyOAuthModelAliasForAuth(latestCfg, providerKey, latestAuthKind, currentAuth.Attributes, models)
		models = appendDistinctModels(models, applyExcludedModels(staticPluginModels, latestExcluded))
		if len(models) == 0 {
			return
		}
		models = applyOAuthSettingsForAuth(latestCfg, providerKey, latestAuthKind, models)
		freshFence := newModelRegistrationFence(currentAuth, latestCfg)
		s.registerResolvedModelsForAuthFenced(currentAuth, freshFence, providerKey, applyModelPrefixes(models, currentAuth.Prefix, latestCfg != nil && latestCfg.ForceModelPrefix))
	}()
}

func looksLikeLiveMistralCredential(token string) bool {
	trimmed := strings.TrimSpace(token)
	// Real OIDC ID tokens are 3-segment JWTs; Mistral API keys are 32+ chars.
	return strings.Count(trimmed, ".") == 2 || len(trimmed) >= 24
}

func convertMistralVibeCatalogModels(discovered []mistralvibe.CatalogModel, staticCatalog []*ModelInfo) []*ModelInfo {
	staticByID := make(map[string]*ModelInfo, len(staticCatalog))
	for _, m := range staticCatalog {
		if m != nil && strings.TrimSpace(m.ID) != "" {
			staticByID[strings.ToLower(strings.TrimSpace(m.ID))] = m
		}
	}

	out := make([]*ModelInfo, 0, len(discovered))
	seen := make(map[string]struct{}, len(discovered))
	nowUnix := time.Now().Unix()

	addModel := func(info *ModelInfo) {
		if info == nil {
			return
		}
		key := strings.ToLower(strings.TrimSpace(info.ID))
		if key == "" {
			return
		}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, info)
	}

	for _, item := range discovered {
		id := strings.TrimSpace(item.ID)
		if id == "" {
			continue
		}
		var info *ModelInfo
		if base, ok := staticByID[strings.ToLower(id)]; ok && base != nil {
			cloned := *base
			info = &cloned
		} else {
			info = &ModelInfo{
				ID:                        id,
				Object:                    "model",
				Created:                   nowUnix,
				Type:                      constant.MistralVibe,
				OwnedBy:                   item.Publisher,
				DisplayName:               item.DisplayName,
				Description:               item.Description,
				SupportedOutputModalities: []string{"text"},
			}
		}
		if item.Publisher != "" {
			info.OwnedBy = item.Publisher
		}
		if info.OwnedBy == "" {
			info.OwnedBy = "mistral"
		}
		if item.DisplayName != "" {
			info.DisplayName = item.DisplayName
		}
		if item.Description != "" && info.Description == "" {
			info.Description = item.Description
		}
		if item.MaxContextLength > 0 {
			info.ContextLength = item.MaxContextLength
			info.InputTokenLimit = item.MaxContextLength
		}
		if item.SupportsVision {
			info.SupportedInputModalities = []string{"text", "image"}
		} else if len(info.SupportedInputModalities) == 0 {
			info.SupportedInputModalities = []string{"text"}
		}
		if len(item.ReasoningLevels) > 0 || item.ReasoningOff {
			info.Thinking = &registry.ThinkingSupport{
				Levels:      append([]string(nil), item.ReasoningLevels...),
				ZeroAllowed: item.ReasoningOff,
			}
		}
		addModel(info)

		for _, alias := range item.Aliases {
			aliasID := strings.TrimSpace(alias)
			if aliasID == "" {
				continue
			}
			if _, exists := seen[strings.ToLower(aliasID)]; exists {
				continue
			}
			aliasClone := *info
			aliasClone.ID = aliasID
			addModel(&aliasClone)
		}
	}
	return out
}
