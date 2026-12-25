package mistralvibe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/json"
)

func TestFetchAvailableModelsIncludesThirdPartyAndServedModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer id-tok" ||
			r.Header.Get(HeaderOrganizationID) != "org-1" ||
			r.Header.Get(HeaderWorkspaceID) != "ws-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/model-catalog":
			if r.URL.Query().Get("surface") != "vibe-code" {
				http.Error(w, "bad surface", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{
					{
						"id":                 "mistral-large-4-0",
						"label":              "Mistral Large 4",
						"publisher":          "Mistral AI",
						"max_context_length": 1048576,
						"parameters":         map[string]any{"reasoning": []string{"low", "medium", "high"}},
						"capabilities":       map[string]any{"completion_chat": true, "function_calling": true, "vision": true},
						"provider":           "mistral",
					},
					{
						"id":                 "zai-glm-5-3-flash",
						"label":              "GLM 5.3 Flash",
						"publisher":          "Z.ai",
						"max_context_length": 1048576,
						"parameters":         map[string]any{"reasoning": []string{"low", "high", "max"}},
						"capabilities":       map[string]any{"completion_chat": true, "function_calling": true, "vision": true},
						"provider":           "mistral",
					},
					{
						"id":                 "deepseek-v4-1-flash-1017",
						"label":              "DeepSeek V4.1 Flash",
						"publisher":          "DeepSeek",
						"max_context_length": 1048576,
						"parameters":         map[string]any{"reasoning": []string{"none", "low", "high", "xhigh", "max"}},
						"capabilities":       map[string]any{"completion_chat": true, "function_calling": true, "vision": true},
						"provider":           "mistral",
					},
					{
						"id":       "locked-higher-plan-model",
						"label":    "Locked",
						"requires": map[string]any{"kind": "higher_plan"},
						"provider": "mistral",
					},
				},
			})
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":                 "zai-glm-5-4",
						"name":               "GLM 5.4",
						"max_context_length": 1048576,
						"capabilities":       map[string]any{"completion_chat": true, "vision": false},
					},
					{
						"id":           "archived-model",
						"archived":     true,
						"capabilities": map[string]any{"completion_chat": true},
					},
					{
						"id":           "mistral-embed",
						"capabilities": map[string]any{"completion_chat": false},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	models, err := FetchAvailableModels(context.Background(), srv.Client(), srv.URL+"/v1", "id-tok", AuthModeOIDC, "org-1", "ws-1")
	if err != nil {
		t.Fatalf("FetchAvailableModels: %v", err)
	}

	byID := make(map[string]CatalogModel, len(models))
	for _, m := range models {
		byID[m.ID] = m
	}

	if _, ok := byID["mistral-large-4-0"]; !ok {
		t.Fatalf("expected mistral-large-4-0 in discovered models")
	}
	glm, okGLM := byID["zai-glm-5-3-flash"]
	if !okGLM || glm.Publisher != "z.ai" || !glm.SupportsVision || len(glm.ReasoningLevels) != 3 {
		t.Fatalf("unexpected zai-glm-5-3-flash entry: %+v", glm)
	}
	ds, okDS := byID["deepseek-v4-1-flash-1017"]
	if !okDS || ds.Publisher != "deepseek" || !ds.ReasoningOff || len(ds.ReasoningLevels) != 4 {
		t.Fatalf("unexpected deepseek-v4-1-flash-1017 entry: %+v", ds)
	}
	glm54, okGLM54 := byID["zai-glm-5-4"]
	if !okGLM54 || glm54.Publisher != "z.ai" {
		t.Fatalf("expected /v1/models third-party model zai-glm-5-4 merged, got %+v", glm54)
	}
	if _, locked := byID["locked-higher-plan-model"]; locked {
		t.Fatalf("expected plan-locked model to be excluded")
	}
	if _, archived := byID["archived-model"]; archived {
		t.Fatalf("expected archived model to be excluded")
	}
	if _, embed := byID["mistral-embed"]; embed {
		t.Fatalf("expected non-chat model to be excluded")
	}
}
