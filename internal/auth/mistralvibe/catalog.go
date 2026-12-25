package mistralvibe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	log "github.com/sirupsen/logrus"
)

const (
	modelCatalogPath    = "/model-catalog?surface=vibe-code"
	servedModelsPath    = "/models"
	modelCatalogTimeout = 8 * time.Second
)

// CatalogModel represents a chat model discovered from Mistral Vibe's
// /v1/model-catalog?surface=vibe-code or /v1/models endpoint (including third-party models).
type CatalogModel struct {
	ID               string
	DisplayName      string
	Description      string
	Publisher        string
	Aliases          []string
	MaxContextLength int
	ReasoningLevels  []string
	ReasoningOff     bool
	SupportsVision   bool
}

type rawModelCatalogResponse struct {
	Models []rawModelCatalogEntry `json:"models"`
}

type rawModelCatalogEntry struct {
	ID               string   `json:"id"`
	Label            string   `json:"label"`
	Aliases          []string `json:"aliases"`
	Description      string   `json:"description"`
	Publisher        string   `json:"publisher"`
	MaxContextLength int      `json:"max_context_length"`
	Parameters       struct {
		Reasoning []string `json:"reasoning"`
	} `json:"parameters"`
	Capabilities *struct {
		CompletionChat  *bool `json:"completion_chat"`
		FunctionCalling *bool `json:"function_calling"`
		Vision          *bool `json:"vision"`
	} `json:"capabilities"`
	Requires any    `json:"requires"`
	Provider string `json:"provider"`
}

type rawServedModelsResponse struct {
	Data []rawServedModel `json:"data"`
}

type rawServedModel struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	OwnedBy          string   `json:"owned_by"`
	Description      string   `json:"description"`
	Aliases          []string `json:"aliases"`
	MaxContextLength int      `json:"max_context_length"`
	Archived         bool     `json:"archived"`
	Deprecation      string   `json:"deprecation"`
	Capabilities     *struct {
		CompletionChat  bool `json:"completion_chat"`
		FunctionCalling bool `json:"function_calling"`
		Vision          bool `json:"vision"`
		Reasoning       bool `json:"reasoning"`
	} `json:"capabilities"`
}

// FetchAvailableModels queries Mistral Vibe's /v1/model-catalog?surface=vibe-code and /v1/models
// endpoints for the given account credentials, returning both first-party Mistral models and
// third-party models (such as GLM, DeepSeek, etc.) accessible to that account.
func FetchAvailableModels(ctx context.Context, httpClient *http.Client, baseURL, bearerToken, authMode, orgID, workspaceID string) ([]CatalogModel, error) {
	bearerToken = strings.TrimSpace(bearerToken)
	if bearerToken == "" {
		return nil, fmt.Errorf("mistral-vibe: bearer token is required to fetch model catalog")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, modelCatalogTimeout)
	defer cancel()

	if httpClient == nil {
		httpClient = &http.Client{Timeout: modelCatalogTimeout}
	}

	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}
	baseURL = strings.TrimSuffix(baseURL, "/chat/completions")

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+bearerToken)
	headers.Set("Accept", "application/json")
	headers.Set("User-Agent", DefaultUserAgent)
	if strings.EqualFold(strings.TrimSpace(authMode), AuthModeOIDC) {
		if org := strings.TrimSpace(orgID); org != "" {
			headers.Set(HeaderOrganizationID, org)
		}
		if ws := strings.TrimSpace(workspaceID); ws != "" {
			headers.Set(HeaderWorkspaceID, ws)
		}
	}

	catalogModels, errCatalog := fetchVibeModelCatalog(reqCtx, httpClient, baseURL+modelCatalogPath, headers)
	servedModels, errServed := fetchServedModels(reqCtx, httpClient, baseURL+servedModelsPath, headers)

	if len(catalogModels) == 0 && len(servedModels) == 0 {
		if errCatalog != nil {
			return nil, errCatalog
		}
		if errServed != nil {
			return nil, errServed
		}
		return nil, nil
	}

	merged := make([]CatalogModel, 0, len(catalogModels)+len(servedModels))
	seen := make(map[string]struct{}, len(catalogModels)+len(servedModels))

	for _, m := range catalogModels {
		key := strings.ToLower(strings.TrimSpace(m.ID))
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, m)
	}
	for _, m := range servedModels {
		key := strings.ToLower(strings.TrimSpace(m.ID))
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, m)
	}
	return merged, nil
}

func fetchVibeModelCatalog(ctx context.Context, client *http.Client, endpoint string, headers http.Header) ([]CatalogModel, error) {
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if errReq != nil {
		return nil, errReq
	}
	req.Header = headers.Clone()

	resp, errDo := client.Do(req)
	if errDo != nil {
		return nil, errDo
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe model-catalog: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, errRead
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mistral-vibe model-catalog returned status %d", resp.StatusCode)
	}

	var raw rawModelCatalogResponse
	if errUnmarshal := json.Unmarshal(body, &raw); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	if len(raw.Models) == 0 {
		return nil, nil
	}

	out := make([]CatalogModel, 0, len(raw.Models))
	for _, entry := range raw.Models {
		id := strings.TrimSpace(entry.ID)
		if id == "" {
			continue
		}
		// Skip entries locked behind a higher plan requirement that this account cannot run.
		if entry.Requires != nil {
			continue
		}
		// Keep entries served via the Mistral API (native or Mistral-hosted third-party models).
		if prov := strings.ToLower(strings.TrimSpace(entry.Provider)); prov != "" && prov != "mistral" {
			continue
		}
		if entry.Capabilities != nil && entry.Capabilities.CompletionChat != nil && !*entry.Capabilities.CompletionChat {
			continue
		}

		label := strings.TrimSpace(entry.Label)
		if label == "" {
			label = id
		}
		publisher := normalizePublisher(entry.Publisher, id)
		var levels []string
		reasoningOff := false
		for _, r := range entry.Parameters.Reasoning {
			v := strings.ToLower(strings.TrimSpace(r))
			if v == "" {
				continue
			}
			if v == "none" || v == "off" {
				reasoningOff = true
				continue
			}
			levels = append(levels, v)
		}
		vision := entry.Capabilities != nil && entry.Capabilities.Vision != nil && *entry.Capabilities.Vision
		out = append(out, CatalogModel{
			ID:               id,
			DisplayName:      label,
			Description:      strings.TrimSpace(entry.Description),
			Publisher:        publisher,
			Aliases:          cleanAliases(entry.Aliases, id),
			MaxContextLength: entry.MaxContextLength,
			ReasoningLevels:  levels,
			ReasoningOff:     reasoningOff,
			SupportsVision:   vision,
		})
	}
	return out, nil
}

func fetchServedModels(ctx context.Context, client *http.Client, endpoint string, headers http.Header) ([]CatalogModel, error) {
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if errReq != nil {
		return nil, errReq
	}
	req.Header = headers.Clone()

	resp, errDo := client.Do(req)
	if errDo != nil {
		return nil, errDo
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe models: close body error: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if errRead != nil {
		return nil, errRead
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mistral-vibe /v1/models returned status %d", resp.StatusCode)
	}

	var raw rawServedModelsResponse
	if errUnmarshal := json.Unmarshal(body, &raw); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	now := time.Now().UTC()
	out := make([]CatalogModel, 0, len(raw.Data))
	for _, item := range raw.Data {
		id := strings.TrimSpace(item.ID)
		if id == "" || item.Archived || isDeprecated(item.Deprecation, now) {
			continue
		}
		if item.Capabilities != nil && !item.Capabilities.CompletionChat {
			continue
		}
		display := strings.TrimSpace(item.Name)
		if display == "" {
			display = id
		}
		vision := item.Capabilities != nil && item.Capabilities.Vision
		out = append(out, CatalogModel{
			ID:               id,
			DisplayName:      display,
			Description:      strings.TrimSpace(item.Description),
			Publisher:        normalizePublisher(item.OwnedBy, id),
			Aliases:          cleanAliases(item.Aliases, id),
			MaxContextLength: item.MaxContextLength,
			SupportsVision:   vision,
		})
	}
	return out, nil
}

func isDeprecated(raw string, now time.Time) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if ts, errParse := time.Parse(layout, trimmed); errParse == nil {
			return !ts.After(now)
		}
	}
	return false
}

func normalizePublisher(raw, modelID string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed != "" && trimmed != "mistralai" && trimmed != "mistral ai" {
		return trimmed
	}
	lowerID := strings.ToLower(strings.TrimSpace(modelID))
	switch {
	case strings.HasPrefix(lowerID, "zai-"), strings.HasPrefix(lowerID, "glm-"):
		return "z.ai"
	case strings.HasPrefix(lowerID, "deepseek-"):
		return "deepseek"
	case strings.HasPrefix(lowerID, "claude-"):
		return "anthropic"
	case strings.HasPrefix(lowerID, "gpt-"), strings.HasPrefix(lowerID, "o1"), strings.HasPrefix(lowerID, "o3"), strings.HasPrefix(lowerID, "o4"):
		return "openai"
	case strings.HasPrefix(lowerID, "gemini-"):
		return "google"
	case strings.HasPrefix(lowerID, "qwen"):
		return "qwen"
	case strings.HasPrefix(lowerID, "kimi"):
		return "moonshot"
	default:
		return "mistral"
	}
}

func cleanAliases(raw []string, selfID string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := map[string]struct{}{strings.ToLower(strings.TrimSpace(selfID)): {}}
	for _, alias := range raw {
		trimmed := strings.TrimSpace(alias)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
