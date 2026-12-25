package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	_ "github.com/router-for-me/CLIProxyAPI/v8/internal/translator"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestMistralVibeExecutorExecuteOIDCAndThinkingNormalization(t *testing.T) {
	var gotAuthHeader, gotOrgHeader, gotWorkspaceHeader string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		gotAuthHeader = r.Header.Get("Authorization")
		gotOrgHeader = r.Header.Get(mistralvibe.HeaderOrganizationID)
		gotWorkspaceHeader = r.Header.Get(mistralvibe.HeaderWorkspaceID)
		gotBody, _ = io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-1",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "mistral-large-4-0",
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role": "assistant",
						"content": []map[string]any{
							{
								"type": "thinking",
								"thinking": []map[string]any{
									{"type": "text", "text": "Let me analyze this."},
								},
							},
							{
								"type": "text",
								"text": "The answer is 42.",
							},
						},
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     12,
				"completion_tokens": 8,
				"total_tokens":      20,
			},
		})
	}))
	defer srv.Close()

	cfg := &config.Config{
		Payload: config.PayloadConfig{
			Override: []config.PayloadRule{
				{
					Models: []config.PayloadModelRule{{Name: "mistral-large-4-0"}},
					Params: map[string]any{"temperature": 0.25},
				},
			},
		},
	}

	auth := &cliproxyauth.Auth{
		ID:       "mistral-vibe-test.json",
		Provider: constant.MistralVibe,
		Metadata: map[string]any{
			"type":            constant.MistralVibe,
			"auth_mode":       mistralvibe.AuthModeOIDC,
			"id_token":        "id-token-secret",
			"access_token":    "access-token-other",
			"organization_id": "org-abc",
			"workspace_id":    "ws-def",
			"base_url":        srv.URL + "/v1",
		},
	}

	reqPayload := []byte(`{
		"model": "mistral-large-4-0",
		"max_completion_tokens": 1024,
		"stream_options": {"include_usage": true},
		"store": true,
		"temperature": 0.9,
		"messages": [
			{"role": "developer", "content": "Be concise."},
			{"role": "user", "content": "What is 6 * 7?"}
		]
	}`)

	exec := NewMistralVibeExecutor(cfg)
	resp, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "mistral-large-4-0",
		Payload: reqPayload,
	}, cliproxyexecutor.Options{
		SourceFormat:   sdktranslator.FormatOpenAI,
		ResponseFormat: sdktranslator.FormatOpenAI,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if gotAuthHeader != "Bearer id-token-secret" {
		t.Fatalf("expected ID token in Authorization header, got %q", gotAuthHeader)
	}
	if gotOrgHeader != "org-abc" || gotWorkspaceHeader != "ws-def" {
		t.Fatalf("unexpected tenant headers: org=%q ws=%q", gotOrgHeader, gotWorkspaceHeader)
	}
	if ojson.GetBytesNoCopy(gotBody, "max_tokens").Int() != 1024 {
		t.Fatalf("expected max_completion_tokens normalized to max_tokens=1024, body=%s", string(gotBody))
	}
	if ojson.GetBytesNoCopy(gotBody, "max_completion_tokens").Exists() ||
		ojson.GetBytesNoCopy(gotBody, "stream_options").Exists() ||
		ojson.GetBytesNoCopy(gotBody, "store").Exists() {
		t.Fatalf("expected unsupported OpenAI fields stripped, body=%s", string(gotBody))
	}
	if ojson.GetBytesNoCopy(gotBody, "messages.0.role").String() != "system" {
		t.Fatalf("expected developer role normalized to system, body=%s", string(gotBody))
	}
	// Verify payload override ran as final semantic barrier.
	if ojson.GetBytesNoCopy(gotBody, "temperature").Float() != 0.25 {
		t.Fatalf("expected payload override temperature=0.25 to win as final barrier, body=%s", string(gotBody))
	}

	if got := ojson.GetBytesNoCopy(resp.Payload, "choices.0.message.content").String(); got != "The answer is 42." {
		t.Fatalf("expected normalized text content, got %q (payload=%s)", got, string(resp.Payload))
	}
	if got := ojson.GetBytesNoCopy(resp.Payload, "choices.0.message.reasoning_content").String(); got != "Let me analyze this." {
		t.Fatalf("expected normalized reasoning_content, got %q (payload=%s)", got, string(resp.Payload))
	}
}

func TestMistralVibeExecutorExecuteStreamThinkingChunks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-mistral-api-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get(mistralvibe.HeaderOrganizationID) != "" {
			http.Error(w, "unexpected org header in api_key mode", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []string{
			`data: {"id":"cmpl-s1","object":"chat.completion.chunk","created":1700000000,"model":"mistral-5-flash","choices":[{"index":0,"delta":{"role":"assistant","content":[{"type":"thinking","thinking":[{"type":"text","text":"Thinking..."}]}]},"finish_reason":null}]}`,
			`data: {"id":"cmpl-s1","object":"chat.completion.chunk","created":1700000000,"model":"mistral-5-flash","choices":[{"index":0,"delta":{"content":[{"type":"text","text":"Hello!"}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":4,"total_tokens":9}}`,
			`data: [DONE]`,
		}
		for _, c := range chunks {
			_, _ = io.WriteString(w, c+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	auth := &cliproxyauth.Auth{
		ID:       "mistral-vibe-key.json",
		Provider: constant.MistralVibe,
		Metadata: map[string]any{
			"type":      constant.MistralVibe,
			"auth_mode": mistralvibe.AuthModeAPIKey,
			"api_key":   "sk-mistral-api-key",
			"base_url":  srv.URL + "/v1",
		},
	}

	exec := NewMistralVibeExecutor(&config.Config{})
	streamRes, err := exec.ExecuteStream(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "mistral-5-flash",
		Payload: []byte(`{"model":"mistral-5-flash","stream":true,"messages":[{"role":"user","content":"Hi"}]}`),
	}, cliproxyexecutor.Options{
		SourceFormat:   sdktranslator.FormatOpenAI,
		ResponseFormat: sdktranslator.FormatOpenAI,
		Stream:         true,
	})
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}

	var combined strings.Builder
	for chunk := range streamRes.Chunks {
		if chunk.Err != nil {
			t.Fatalf("stream chunk error: %v", chunk.Err)
		}
		combined.Write(chunk.Payload)
		combined.WriteByte('\n')
	}
	output := combined.String()
	if !strings.Contains(output, `"reasoning_content":"Thinking..."`) {
		t.Fatalf("expected normalized reasoning_content in stream, got:\n%s", output)
	}
	if !strings.Contains(output, `"content":"Hello!"`) {
		t.Fatalf("expected normalized content in stream, got:\n%s", output)
	}
}

func TestMistralVibeExecutorLazyTenantDiscoveryAndReasoningReplay(t *testing.T) {
	var gotOrg, gotWS string
	var gotBody []byte
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/users/me/workspaces":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workspaces": []map[string]any{
					{"id": "ws-lazy", "organization_id": "org-lazy"},
				},
			})
		case "/v1/chat/completions":
			gotOrg = r.Header.Get(mistralvibe.HeaderOrganizationID)
			gotWS = r.Header.Get(mistralvibe.HeaderWorkspaceID)
			gotBody, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-2",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   "mistral-large-4-0",
				"choices": []map[string]any{
					{
						"index":         0,
						"message":       map[string]any{"role": "assistant", "content": "ok"},
						"finish_reason": "stop",
					},
				},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	auth := &cliproxyauth.Auth{
		ID:       "mistral-vibe-lazy.json",
		Provider: constant.MistralVibe,
		Metadata: map[string]any{
			"type":      constant.MistralVibe,
			"auth_mode": mistralvibe.AuthModeOIDC,
			"id_token":  "id-lazy",
			"audience":  srv.URL,
			"base_url":  srv.URL + "/v1",
		},
	}

	reqPayload := []byte(`{
		"model": "mistral-large-4-0",
		"reasoning_effort": "high",
		"messages": [
			{"role": "user", "content": "Step 1"},
			{"role": "assistant", "reasoning_content": "Prior thought", "content": "Prior answer"},
			{"role": "user", "content": "Step 2"}
		]
	}`)

	exec := NewMistralVibeExecutor(&config.Config{})
	_, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "mistral-large-4-0",
		Payload: reqPayload,
	}, cliproxyexecutor.Options{
		SourceFormat:   sdktranslator.FormatOpenAI,
		ResponseFormat: sdktranslator.FormatOpenAI,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if gotOrg != "org-lazy" || gotWS != "ws-lazy" {
		t.Fatalf("expected lazily discovered org-lazy/ws-lazy, got %q/%q", gotOrg, gotWS)
	}
	if ojson.GetBytesNoCopy(gotBody, "messages.1.reasoning_content").Exists() {
		t.Fatalf("expected assistant reasoning_content field removed, body=%s", string(gotBody))
	}
	if ojson.GetBytesNoCopy(gotBody, "messages.1.content.0.type").String() != "thinking" ||
		ojson.GetBytesNoCopy(gotBody, "messages.1.content.0.thinking.0.text").String() != "Prior thought" ||
		ojson.GetBytesNoCopy(gotBody, "messages.1.content.1.text").String() != "Prior answer" {
		t.Fatalf("expected assistant reasoning_content converted to Mistral thinking chunks, body=%s", string(gotBody))
	}

	// Also verify CountTokens works cleanly.
	countResp, errCount := exec.CountTokens(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "mistral-large-4-0",
		Payload: reqPayload,
	}, cliproxyexecutor.Options{
		SourceFormat:   sdktranslator.FormatOpenAI,
		ResponseFormat: sdktranslator.FormatOpenAI,
	})
	if errCount != nil {
		t.Fatalf("CountTokens failed: %v", errCount)
	}
	if len(countResp.Payload) == 0 {
		t.Fatalf("expected non-empty CountTokens payload")
	}
}
