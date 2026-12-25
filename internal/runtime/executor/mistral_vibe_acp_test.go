package executor

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const mistralVibeACPHelperEnv = "GO_WANT_MISTRAL_VIBE_ACP_HELPER"

// TestMistralVibeACPHelperProcess acts as a deterministic mock vibe-acp JSON-RPC 2.0 server
// when spawned as a subprocess by ACP unit tests.
func TestMistralVibeACPHelperProcess(t *testing.T) {
	if os.Getenv(mistralVibeACPHelperEnv) != "1" {
		return
	}

	mode := os.Getenv("MOCK_VIBE_ACP_MODE")
	recordPath := os.Getenv("MOCK_VIBE_ACP_RECORD")

	recorded := map[string]any{
		"vibe_home":               os.Getenv("VIBE_HOME"),
		"vibe_token_store":        os.Getenv("VIBE_TOKEN_STORE"),
		"vibe_auth_mechanism":     os.Getenv("VIBE_AUTH_MECHANISM"),
		"vibe_active_model":       os.Getenv("VIBE_ACTIVE_MODEL"),
		"vibe_disabled_tools":     os.Getenv("VIBE_DISABLED_TOOLS"),
		"mistral_api_key_present": os.Getenv("MISTRAL_API_KEY") != "",
		"config_options":          map[string]string{},
		"permission_cancelled":    false,
	}

	// Capture isolated VIBE_HOME credential files while the request is live.
	if vibeHome := os.Getenv("VIBE_HOME"); vibeHome != "" {
		if raw, err := os.ReadFile(filepath.Join(vibeHome, "oidc_tokens.json")); err == nil {
			recorded["oidc_tokens_json"] = string(raw)
		}
		if raw, err := os.ReadFile(filepath.Join(vibeHome, "auth_mechanism.json")); err == nil {
			recorded["auth_mechanism_json"] = string(raw)
		}
	}

	reader := bufio.NewReader(os.Stdin)
	writeMsg := func(v any) {
		raw, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(raw, '\n'))
	}
	saveRecord := func() {
		if recordPath == "" {
			return
		}
		raw, _ := json.Marshal(recorded)
		_ = os.WriteFile(recordPath, raw, 0600)
	}
	defer saveRecord()

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			saveRecord()
			os.Exit(0)
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			if err != nil {
				saveRecord()
				os.Exit(0)
			}
			continue
		}

		id := ojson.Get(trimmed, "id").Int()
		method := ojson.Get(trimmed, "method").String()
		switch method {
		case "initialize":
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"protocolVersion": 1,
				},
			})
		case "session/new":
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"sessionId": "sess-mock-1",
				},
			})
		case "session/set_config_option":
			cfgID := ojson.Get(trimmed, "params.configId").String()
			cfgVal := ojson.Get(trimmed, "params.value").String()
			recorded["config_options"].(map[string]string)[cfgID] = cfgVal
			if mode == "model_error" && cfgID == "model" {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"error": map[string]any{
						"code":    -32602,
						"message": "Unknown model " + cfgVal,
					},
				})
				continue
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result":  map[string]any{"configOptions": []any{}},
			})
		case "session/prompt":
			recorded["prompt_raw"] = ojson.Get(trimmed, "params.prompt").Raw
			if mode == "request_permission" {
				// Send a server->client permission request and verify the client cancels it.
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      999,
					"method":  "session/request_permission",
					"params": map[string]any{
						"sessionId": "sess-mock-1",
						"toolCall":  map[string]any{"title": "bash"},
					},
				})
				replyLine, errReply := reader.ReadBytes('\n')
				if errReply == nil {
					outcome := ojson.GetBytesNoCopy(replyLine, "result.outcome.outcome").String()
					recorded["permission_cancelled"] = outcome == "cancelled"
				}
			}

			if mode == "auth_error" {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"error": map[string]any{
						"code":    -32000,
						"message": "401 Unauthorized: token expired",
					},
				})
				continue
			}

			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": "sess-mock-1",
					"update": map[string]any{
						"sessionUpdate": "agent_thought_chunk",
						"content": map[string]any{
							"type": "text",
							"text": "Plan step 1. ",
						},
					},
				},
			})
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": "sess-mock-1",
					"update": map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content": map[string]any{
							"type": "text",
							"text": "Hello ",
						},
					},
				},
			})
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": "sess-mock-1",
					"update": map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content": map[string]any{
							"type": "text",
							"text": "from Vibe ACP!",
						},
					},
				},
			})
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"stopReason": "end_turn",
					"usage": map[string]any{
						"inputTokens":      12,
						"outputTokens":     7,
						"totalTokens":      19,
						"cachedReadTokens": 4,
					},
				},
			})
			saveRecord()
		}
		if err != nil {
			saveRecord()
			os.Exit(0)
		}
	}
}

func testMistralVibeACPAuth(t *testing.T, subject, orgID, workspaceID string) *cliproxyauth.Auth {
	t.Helper()
	return &cliproxyauth.Auth{
		ID:       "mistral-vibe-" + subject,
		Provider: "mistral-vibe",
		Metadata: map[string]any{
			"use_acp":  "true",
			"acp_bin":  os.Args[0],
			"acp_args": "-test.run=TestMistralVibeACPHelperProcess",
		},
		Storage: &mistralvibe.TokenStorage{
			Type:           mistralvibe.ProviderID,
			AuthMode:       mistralvibe.AuthModeOIDC,
			IDToken:        "id-tok-" + subject,
			AccessToken:    "acc-tok-" + subject,
			RefreshToken:   "ref-tok-" + subject,
			Issuer:         mistralvibe.DefaultIssuer,
			ClientID:       mistralvibe.DefaultClientID,
			Audience:       mistralvibe.DefaultAudience,
			Subject:        subject,
			OrganizationID: orgID,
			WorkspaceID:    workspaceID,
			Expired:        "2099-01-01T00:00:00Z",
			IDTokenExpired: "2099-01-01T00:00:00Z",
		},
	}
}

func TestMistralVibeExecutor_ACPExecuteNonStreamAndIsolation(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "record.json")
	t.Setenv(mistralVibeACPHelperEnv, "1")
	t.Setenv("MOCK_VIBE_ACP_MODE", "request_permission")
	t.Setenv("MOCK_VIBE_ACP_RECORD", recordPath)
	t.Setenv("MISTRAL_API_KEY", "should-be-stripped")

	exec := NewMistralVibeExecutor(&config.Config{})
	auth := testMistralVibeACPAuth(t, "user-alice", "org-alice", "ws-alice")

	// Include a tiny valid base64 PNG data URL alongside text + system prompt.
	pngB64 := base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	payload := fmt.Sprintf(`{
		"model": "zai-glm-5-3-flash",
		"max_tokens": 256,
		"reasoning_effort": "high",
		"messages": [
			{"role": "system", "content": "Be concise."},
			{"role": "user", "content": [
				{"type": "text", "text": "What is in this image?"},
				{"type": "image_url", "image_url": {"url": "data:image/png;base64,%s"}}
			]}
		]
	}`, pngB64)

	resp, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "zai-glm-5-3-flash",
		Payload: []byte(payload),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai"),
	})
	if err != nil {
		t.Fatalf("Execute via ACP failed: %v", err)
	}
	if got := resp.Headers.Get("X-Mistral-Vibe-Transport"); got != "acp" {
		t.Fatalf("expected X-Mistral-Vibe-Transport=acp, got %q", got)
	}
	if got := ojson.GetBytesNoCopy(resp.Payload, "choices.0.message.content").String(); got != "Hello from Vibe ACP!" {
		t.Fatalf("unexpected content: %q", got)
	}
	if got := ojson.GetBytesNoCopy(resp.Payload, "choices.0.message.reasoning_content").String(); got != "Plan step 1. " {
		t.Fatalf("unexpected reasoning_content: %q", got)
	}
	if got := ojson.GetBytesNoCopy(resp.Payload, "usage.total_tokens").Int(); got != 19 {
		t.Fatalf("unexpected total_tokens: %d", got)
	}
	if got := ojson.GetBytesNoCopy(resp.Payload, "usage.prompt_tokens_details.cached_tokens").Int(); got != 4 {
		t.Fatalf("unexpected cached_tokens: %d", got)
	}

	rawRec, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatalf("read mock record: %v", err)
	}
	if ojson.GetBytesNoCopy(rawRec, "mistral_api_key_present").Bool() {
		t.Fatalf("expected MISTRAL_API_KEY to be stripped in OIDC ACP mode")
	}
	if got := ojson.GetBytesNoCopy(rawRec, "vibe_token_store").String(); got != "file" {
		t.Fatalf("expected VIBE_TOKEN_STORE=file, got %q", got)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "vibe_auth_mechanism").String(); got != "oidc" {
		t.Fatalf("expected VIBE_AUTH_MECHANISM=oidc, got %q", got)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "config_options.model").String(); got != "zai-glm-5-3-flash" {
		t.Fatalf("expected model config option zai-glm-5-3-flash, got %q", got)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "config_options.thinking").String(); got != "high" {
		t.Fatalf("expected thinking config option high, got %q", got)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "config_options.max_tokens").String(); got != "256" {
		t.Fatalf("expected max_tokens config option 256, got %q", got)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "config_options.max_turns").String(); got != "1" {
		t.Fatalf("expected max_turns config option 1, got %q", got)
	}
	if !ojson.GetBytesNoCopy(rawRec, "permission_cancelled").Bool() {
		t.Fatalf("expected session/request_permission to be cancelled")
	}

	// Verify isolated VIBE_HOME was cleaned up after request completion.
	vibeHome := ojson.GetBytesNoCopy(rawRec, "vibe_home").String()
	if vibeHome == "" {
		t.Fatalf("expected VIBE_HOME to be set")
	}
	if _, errStat := os.Stat(vibeHome); !os.IsNotExist(errStat) {
		t.Fatalf("expected isolated VIBE_HOME %s to be cleaned up", vibeHome)
	}

	// Verify OIDC tokens file schema matched Vibe's FileTokenStore + OidcTokens contract.
	oidcStoreRaw := ojson.GetBytesNoCopy(rawRec, "oidc_tokens_json").String()
	innerEntry := ojson.Get(oidcStoreRaw, `entries.cli-oidc\:v1\:tokens`).String()
	if got := ojson.Get(innerEntry, "id_token").String(); got != "id-tok-user-alice" {
		t.Fatalf("unexpected oidc id_token: %q", got)
	}
	if got := ojson.Get(innerEntry, "tenant.organization_id").String(); got != "org-alice" {
		t.Fatalf("unexpected tenant.organization_id: %q", got)
	}
	if got := ojson.Get(innerEntry, "tenant.workspace_id").String(); got != "ws-alice" {
		t.Fatalf("unexpected tenant.workspace_id: %q", got)
	}

	// Verify image block was forwarded in session/prompt.
	promptRaw := ojson.GetBytesNoCopy(rawRec, "prompt_raw").String()
	if got := ojson.Get(promptRaw, "1.type").String(); got != "image" {
		t.Fatalf("expected second prompt block to be image, got %q (raw=%s)", got, promptRaw)
	}
	if got := ojson.Get(promptRaw, "1.mimeType").String(); got != "image/png" {
		t.Fatalf("expected image/png mimeType, got %q", got)
	}
}

func TestMistralVibeExecutor_ACPExecuteStream(t *testing.T) {
	t.Setenv(mistralVibeACPHelperEnv, "1")
	t.Setenv("MOCK_VIBE_ACP_MODE", "")
	t.Setenv("MOCK_VIBE_ACP_RECORD", "")

	exec := NewMistralVibeExecutor(&config.Config{})
	auth := testMistralVibeACPAuth(t, "user-stream", "org-1", "ws-1")

	streamRes, err := exec.ExecuteStream(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "mistral-vibe-cli-fast",
		Payload: []byte(`{"model":"mistral-vibe-cli-fast","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai"),
		Stream:       true,
	})
	if err != nil {
		t.Fatalf("ExecuteStream via ACP failed: %v", err)
	}
	if got := streamRes.Headers.Get("X-Mistral-Vibe-Transport"); got != "acp" {
		t.Fatalf("expected X-Mistral-Vibe-Transport=acp, got %q", got)
	}

	var textBuf strings.Builder
	var reasonBuf strings.Builder
	var sawFinish bool
	var sawUsage bool
	for chunk := range streamRes.Chunks {
		if chunk.Err != nil {
			t.Fatalf("unexpected stream error: %v", chunk.Err)
		}
		line := strings.TrimSpace(string(chunk.Payload))
		line = strings.TrimPrefix(line, "data:")
		line = strings.TrimSpace(line)
		if line == "" || line == "[DONE]" {
			continue
		}
		if c := ojson.Get(line, "choices.0.delta.content").String(); c != "" {
			textBuf.WriteString(c)
		}
		if r := ojson.Get(line, "choices.0.delta.reasoning_content").String(); r != "" {
			reasonBuf.WriteString(r)
		}
		if fr := ojson.Get(line, "choices.0.finish_reason").String(); fr == "stop" {
			sawFinish = true
		}
		if ojson.Get(line, "usage.total_tokens").Int() == 19 {
			sawUsage = true
		}
	}

	if got := textBuf.String(); got != "Hello from Vibe ACP!" {
		t.Fatalf("unexpected streamed content: %q", got)
	}
	if got := reasonBuf.String(); got != "Plan step 1. " {
		t.Fatalf("unexpected streamed reasoning: %q", got)
	}
	if !sawFinish || !sawUsage {
		t.Fatalf("expected finish_reason and usage in stream (finish=%v usage=%v)", sawFinish, sawUsage)
	}
}

func TestMistralVibeExecutor_ACPPayloadConfigFinalBarrier(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "barrier.json")
	t.Setenv(mistralVibeACPHelperEnv, "1")
	t.Setenv("MOCK_VIBE_ACP_MODE", "")
	t.Setenv("MOCK_VIBE_ACP_RECORD", recordPath)

	cfg := &config.Config{
		Payload: config.PayloadConfig{
			Override: []config.PayloadRule{
				{
					Models: []config.PayloadModelRule{
						{Name: "mistral-vibe-cli-fast", Protocol: "openai"},
					},
					Params: map[string]any{
						"max_tokens":       128,
						"reasoning_effort": "low",
					},
				},
			},
		},
	}

	exec := NewMistralVibeExecutor(cfg)
	auth := testMistralVibeACPAuth(t, "user-barrier", "org-b", "ws-b")

	_, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "mistral-vibe-cli-fast",
		Payload: []byte(`{"model":"mistral-vibe-cli-fast","max_tokens":999,"reasoning_effort":"high","messages":[{"role":"user","content":"test"}]}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai"),
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	rawRec, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatalf("read barrier record: %v", err)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "config_options.max_tokens").String(); got != "128" {
		t.Fatalf("payload override max_tokens was not respected: got %q", got)
	}
	if got := ojson.GetBytesNoCopy(rawRec, "config_options.thinking").String(); got != "low" {
		t.Fatalf("payload override reasoning_effort was not respected: got %q", got)
	}
}

func TestMistralVibeExecutor_ACPConcurrentMultiUserIsolation(t *testing.T) {
	t.Setenv(mistralVibeACPHelperEnv, "1")
	t.Setenv("MOCK_VIBE_ACP_MODE", "")
	t.Setenv("MOCK_VIBE_ACP_RECORD", "")

	exec := NewMistralVibeExecutor(&config.Config{})
	authA := testMistralVibeACPAuth(t, "user-a", "org-a", "ws-a")
	authB := testMistralVibeACPAuth(t, "user-b", "org-b", "ws-b")

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, a := range []*cliproxyauth.Auth{authA, authB} {
		wg.Add(1)
		go func(auth *cliproxyauth.Auth) {
			defer wg.Done()
			resp, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
				Model:   "mistral-vibe-cli-fast",
				Payload: []byte(`{"model":"mistral-vibe-cli-fast","messages":[{"role":"user","content":"hi"}]}`),
			}, cliproxyexecutor.Options{
				SourceFormat: sdktranslator.FromString("openai"),
			})
			if err != nil {
				errs <- err
				return
			}
			if ojson.GetBytesNoCopy(resp.Payload, "choices.0.message.content").String() != "Hello from Vibe ACP!" {
				errs <- fmt.Errorf("unexpected response for %s", auth.ID)
			}
		}(a)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ACP execution failed: %v", err)
	}
}

func TestMistralVibeExecutor_ACPForcedModeErrors(t *testing.T) {
	t.Setenv(mistralVibeACPHelperEnv, "1")

	t.Run("forced_acp_rejects_client_tools", func(t *testing.T) {
		auth := testMistralVibeACPAuth(t, "user-tools", "org-t", "ws-t")
		_, err := helps.ResolveMistralVibeACPDecision(auth, []byte(`{"model":"mistral-vibe-cli-fast","tools":[{"type":"function","function":{"name":"f"}}]}`))
		if err == nil {
			t.Fatalf("expected error when client tools are passed in forced ACP mode")
		}
		acpErr, ok := err.(*helps.MistralVibeACPError)
		if !ok || acpErr.StatusCode() != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 MistralVibeACPError, got %T %v", err, err)
		}
	})

	t.Run("forced_acp_missing_binary", func(t *testing.T) {
		auth := &cliproxyauth.Auth{
			ID:       "mistral-vibe-missing",
			Provider: "mistral-vibe",
			Metadata: map[string]any{
				"use_acp": "true",
				"acp_bin": "/nonexistent/path/to/vibe-acp-missing",
			},
		}
		_, err := helps.ResolveMistralVibeACPDecision(auth, []byte(`{"model":"mistral-vibe-cli-fast","messages":[{"role":"user","content":"hi"}]}`))
		if err == nil {
			t.Fatalf("expected error when vibe-acp binary is missing in forced ACP mode")
		}
		acpErr, ok := err.(*helps.MistralVibeACPError)
		if !ok || acpErr.StatusCode() != http.StatusServiceUnavailable {
			t.Fatalf("expected HTTP 503 MistralVibeACPError, got %T %v", err, err)
		}
	})

	t.Run("acp_rpc_401_maps_to_unauthorized", func(t *testing.T) {
		t.Setenv("MOCK_VIBE_ACP_MODE", "auth_error")
		t.Setenv("MOCK_VIBE_ACP_RECORD", "")
		exec := NewMistralVibeExecutor(&config.Config{})
		auth := testMistralVibeACPAuth(t, "user-401", "org-1", "ws-1")
		_, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
			Model:   "mistral-vibe-cli-fast",
			Payload: []byte(`{"model":"mistral-vibe-cli-fast","messages":[{"role":"user","content":"hi"}]}`),
		}, cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai"),
		})
		if err == nil {
			t.Fatalf("expected 401 error from ACP")
		}
		sErr, ok := err.(statusErr)
		if !ok || sErr.StatusCode() != http.StatusUnauthorized {
			t.Fatalf("expected statusErr 401, got %T %v", err, err)
		}
	})
}

func TestMistralVibeACPDefaultsToDirectHTTP(t *testing.T) {
	payload := []byte(`{"model":"mistral-5-0-flash","messages":[{"role":"user","content":"hi"}]}`)
	newAuth := func(metadata map[string]any) *cliproxyauth.Auth {
		return &cliproxyauth.Auth{ID: "mistral-vibe-default.json", Provider: "mistral-vibe", Metadata: metadata}
	}

	t.Run("unset mode ignores an available vibe-acp", func(t *testing.T) {
		t.Setenv(helps.MistralVibeACPModeEnv, "")
		t.Setenv(helps.MistralVibeACPBinEnv, "/bin/sh")
		decision, err := helps.ResolveMistralVibeACPDecision(newAuth(nil), payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if decision.UseACP {
			t.Fatalf("expected the direct HTTP path by default, got ACP via %q", decision.Command)
		}
	})

	t.Run("auto opts into a discovered vibe-acp", func(t *testing.T) {
		t.Setenv(helps.MistralVibeACPModeEnv, "auto")
		t.Setenv(helps.MistralVibeACPBinEnv, "/bin/sh")
		decision, err := helps.ResolveMistralVibeACPDecision(newAuth(nil), payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !decision.UseACP {
			t.Fatalf("expected ACP in auto mode")
		}
	})

	t.Run("auth record overrides the default", func(t *testing.T) {
		t.Setenv(helps.MistralVibeACPModeEnv, "")
		t.Setenv(helps.MistralVibeACPBinEnv, "/bin/sh")
		decision, err := helps.ResolveMistralVibeACPDecision(newAuth(map[string]any{"use_acp": "auto"}), payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !decision.UseACP {
			t.Fatalf("expected ACP when the auth record asks for auto")
		}
	})
}
