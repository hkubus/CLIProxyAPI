package cliproxy

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

func TestConvertMistralVibeCatalogModelsIncludesThirdPartyAndAliases(t *testing.T) {
	discovered := []mistralvibe.CatalogModel{
		{
			ID:               "mistral-large-4-0",
			DisplayName:      "Mistral Large 4",
			Publisher:        "mistral",
			MaxContextLength: 1048576,
			ReasoningLevels:  []string{"low", "medium", "high"},
			SupportsVision:   true,
		},
		{
			ID:               "zai-glm-5-3-flash",
			DisplayName:      "GLM 5.3 Flash",
			Publisher:        "z.ai",
			Aliases:          []string{"glm-5-3-flash"},
			MaxContextLength: 1048576,
			ReasoningLevels:  []string{"low", "high", "max"},
			SupportsVision:   true,
		},
		{
			ID:               "claude-sonnet-4-6",
			DisplayName:      "Claude Sonnet 4.6",
			Publisher:        "anthropic",
			MaxContextLength: 1000000,
			ReasoningLevels:  []string{"low", "medium", "high"},
			ReasoningOff:     true,
			SupportsVision:   true,
		},
	}

	models := convertMistralVibeCatalogModels(discovered, registry.GetMistralVibeModels())
	byID := make(map[string]*ModelInfo, len(models))
	for _, m := range models {
		byID[m.ID] = m
	}

	if got := byID["zai-glm-5-3-flash"]; got == nil || got.OwnedBy != "z.ai" || got.Type != "mistral-vibe" {
		t.Fatalf("expected zai-glm-5-3-flash owned by z.ai, got %+v", got)
	}
	if got := byID["glm-5-3-flash"]; got == nil || got.OwnedBy != "z.ai" {
		t.Fatalf("expected alias glm-5-3-flash to be registered, got %+v", got)
	}
	if got := byID["claude-sonnet-4-6"]; got == nil || got.OwnedBy != "anthropic" || got.Thinking == nil || !got.Thinking.ZeroAllowed {
		t.Fatalf("expected dynamic third-party model claude-sonnet-4-6, got %+v", got)
	}
}
