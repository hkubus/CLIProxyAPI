package helps

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	// MistralVibeACPModeEnv controls whether Mistral Vibe requests route through vibe-acp.
	// Supported values: "never" (default), "auto" (best effort), "true"/"1"/"always",
	// "false"/"0"/"never".
	MistralVibeACPModeEnv = "MISTRAL_VIBE_USE_ACP"
	// MistralVibeACPBinEnv overrides the vibe-acp executable (or command + args).
	MistralVibeACPBinEnv = "MISTRAL_VIBE_ACP_BIN"
	// MistralVibeACPArgsEnv appends extra arguments to the vibe-acp command.
	MistralVibeACPArgsEnv = "MISTRAL_VIBE_ACP_ARGS"

	mistralVibeACPDefaultBin  = "vibe-acp"
	mistralVibeOIDCTokenEntry = "cli-oidc:v1:tokens"
	mistralVibeACPSessionWait = 2 * time.Second
	mistralVibeACPStrErrCap   = 4096
)

// MistralVibeACPDecision captures whether a request should execute via vibe-acp or direct HTTP.
type MistralVibeACPDecision struct {
	UseACP  bool
	Command string
	Args    []string
}

// MistralVibeACPError represents a structured HTTP-mappable error from ACP routing or execution.
type MistralVibeACPError struct {
	Code    int
	Message string
	Cause   error
}

func (e *MistralVibeACPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return "mistral-vibe ACP error"
}

func (e *MistralVibeACPError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// StatusCode returns the HTTP status code associated with this ACP error.
func (e *MistralVibeACPError) StatusCode() int {
	if e == nil || e.Code <= 0 {
		return http.StatusBadGateway
	}
	return e.Code
}

// MistralVibeACPUsage holds token counts returned by vibe-acp's session/prompt result.
type MistralVibeACPUsage struct {
	InputTokens      int64
	OutputTokens     int64
	TotalTokens      int64
	CachedReadTokens int64
}

// MistralVibeACPPromptBlock represents one ACP content block in session/prompt.
type MistralVibeACPPromptBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Data     string `json:"data,omitempty"`
}

// MistralVibeACPPromptRequest holds the normalized request parameters sent to vibe-acp.
type MistralVibeACPPromptRequest struct {
	Model        string
	MaxTokens    int
	Thinking     string
	PromptBlocks []MistralVibeACPPromptBlock
}

// MistralVibeACPResult captures the final aggregated result of a vibe-acp turn.
type MistralVibeACPResult struct {
	Text         string
	Reasoning    string
	FinishReason string
	Usage        MistralVibeACPUsage
}

// MistralVibeACPCallbacks receives incremental text and reasoning chunks during a vibe-acp turn.
type MistralVibeACPCallbacks struct {
	OnText    func(chunk string) error
	OnThought func(chunk string) error
}

// ResolveMistralVibeACPDecision decides whether a finalized OpenAI request payload should
// execute via vibe-acp or direct HTTP. Both transports bill the same Vibe allowance, so the
// choice is about fidelity and latency: ACP runs a whole Vibe session per request and cannot
// carry client-defined tools, while direct HTTP supports tools at a fraction of the cost.
func ResolveMistralVibeACPDecision(auth *cliproxyauth.Auth, finalizedPayload []byte) (MistralVibeACPDecision, error) {
	mode := resolveMistralVibeACPMode(auth)
	if mode == "never" {
		return MistralVibeACPDecision{UseACP: false}, nil
	}

	hasTools := mistralVibePayloadHasClientTools(finalizedPayload)
	if hasTools {
		if mode == "always" {
			return MistralVibeACPDecision{}, &MistralVibeACPError{
				Code:    http.StatusBadRequest,
				Message: "mistral-vibe ACP mode does not support client-managed tools; disable ACP (MISTRAL_VIBE_USE_ACP=0) or omit tools",
			}
		}
		return MistralVibeACPDecision{UseACP: false}, nil
	}

	cmd, args, ok := resolveMistralVibeACPCommand(auth)
	if !ok {
		if mode == "always" {
			return MistralVibeACPDecision{}, &MistralVibeACPError{
				Code:    http.StatusServiceUnavailable,
				Message: "mistral-vibe ACP mode is enabled but vibe-acp was not found; install mistral-vibe or set MISTRAL_VIBE_ACP_BIN",
			}
		}
		return MistralVibeACPDecision{UseACP: false}, nil
	}

	return MistralVibeACPDecision{
		UseACP:  true,
		Command: cmd,
		Args:    args,
	}, nil
}

func resolveMistralVibeACPMode(auth *cliproxyauth.Auth) string {
	raw := readMistralVibeAuthField(auth, "use_acp")
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv(MistralVibeACPModeEnv))
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on", "always", "force", "required":
		return "always"
	case "auto", "best-effort", "prefer":
		return "auto"
	case "0", "false", "no", "off", "never", "http", "direct":
		return "never"
	default:
		return "never"
	}
}

func resolveMistralVibeACPCommand(auth *cliproxyauth.Auth) (string, []string, bool) {
	rawBin := readMistralVibeAuthField(auth, "acp_bin")
	if rawBin == "" {
		rawBin = strings.TrimSpace(os.Getenv(MistralVibeACPBinEnv))
	}
	rawArgs := readMistralVibeAuthField(auth, "acp_args")
	if rawArgs == "" {
		rawArgs = strings.TrimSpace(os.Getenv(MistralVibeACPArgsEnv))
	}

	var cmd string
	var args []string
	if rawBin != "" {
		cmd, args = splitCommandSpec(rawBin)
	} else {
		path, err := exec.LookPath(mistralVibeACPDefaultBin)
		if err != nil || strings.TrimSpace(path) == "" {
			return "", nil, false
		}
		cmd = path
	}
	if cmd == "" {
		return "", nil, false
	}

	if resolved, err := exec.LookPath(cmd); err == nil && strings.TrimSpace(resolved) != "" {
		cmd = resolved
	} else if _, errStat := os.Stat(cmd); errStat != nil {
		return "", nil, false
	}

	if rawArgs != "" {
		args = append(args, strings.Fields(rawArgs)...)
	}
	return cmd, args, true
}

func splitCommandSpec(raw string) (string, []string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if _, err := os.Stat(trimmed); err == nil {
		return trimmed, nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", nil
	}
	if len(fields) == 1 {
		return fields[0], nil
	}
	return fields[0], fields[1:]
}

func readMistralVibeAuthField(auth *cliproxyauth.Auth, key string) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		switch v := auth.Metadata[key].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		case bool:
			if v {
				return "true"
			}
			return "false"
		}
	}
	if auth.Attributes != nil {
		if v := strings.TrimSpace(auth.Attributes[key]); v != "" {
			return v
		}
	}
	return ""
}

func mistralVibePayloadHasClientTools(payload []byte) bool {
	if len(payload) == 0 || !ojson.ValidBytes(payload) {
		return false
	}
	tools := ojson.GetBytesNoCopy(payload, "tools")
	if tools.Exists() && tools.IsArray() && len(tools.Array()) > 0 {
		return true
	}
	functions := ojson.GetBytesNoCopy(payload, "functions")
	return functions.Exists() && functions.IsArray() && len(functions.Array()) > 0
}

// BuildMistralVibeACPPromptRequest converts a finalized OpenAI chat completions payload
// into ACP prompt blocks and session config options.
func BuildMistralVibeACPPromptRequest(finalizedPayload []byte, fallbackModel string) (MistralVibeACPPromptRequest, error) {
	if len(finalizedPayload) == 0 || !ojson.ValidBytes(finalizedPayload) {
		return MistralVibeACPPromptRequest{}, &MistralVibeACPError{
			Code:    http.StatusBadRequest,
			Message: "mistral-vibe ACP: invalid JSON request payload",
		}
	}

	model := strings.TrimSpace(ojson.GetBytesNoCopy(finalizedPayload, "model").String())
	if model == "" {
		model = NormalizeMistralVibeModel(fallbackModel)
	}

	maxTokens := 0
	if mt := ojson.GetBytesNoCopy(finalizedPayload, "max_tokens"); mt.Exists() {
		if v := int(mt.Int()); v > 0 {
			maxTokens = v
		}
	}

	thinkingLevel := mapMistralVibeACPThinking(ojson.GetBytesNoCopy(finalizedPayload, "reasoning_effort").String())

	messages := ojson.GetBytesNoCopy(finalizedPayload, "messages")
	if !messages.Exists() || !messages.IsArray() || len(messages.Array()) == 0 {
		return MistralVibeACPPromptRequest{}, &MistralVibeACPError{
			Code:    http.StatusBadRequest,
			Message: "mistral-vibe ACP: request contains no messages",
		}
	}

	type formattedMessage struct {
		role   string
		text   string
		images []MistralVibeACPPromptBlock
	}

	msgList := messages.Array()
	systemParts := make([]string, 0, 1)
	convo := make([]formattedMessage, 0, len(msgList))
	allImages := make([]MistralVibeACPPromptBlock, 0)

	for _, msg := range msgList {
		role := strings.ToLower(strings.TrimSpace(msg.Get("role").String()))
		if role == "" {
			role = "user"
		}
		text, images := extractMistralVibeMessageContent(msg.Get("content"))
		allImages = append(allImages, images...)
		switch role {
		case "system", "developer":
			if strings.TrimSpace(text) != "" {
				systemParts = append(systemParts, strings.TrimSpace(text))
			}
		default:
			convo = append(convo, formattedMessage{
				role:   role,
				text:   text,
				images: images,
			})
		}
	}

	var promptText strings.Builder
	if len(systemParts) > 0 {
		promptText.WriteString("System instructions:\n")
		promptText.WriteString(strings.Join(systemParts, "\n\n"))
		promptText.WriteString("\n\n")
	}

	if len(convo) == 1 && convo[0].role == "user" {
		promptText.WriteString(convo[0].text)
	} else {
		for idx, item := range convo {
			if idx > 0 {
				promptText.WriteString("\n\n")
			}
			label := "User"
			switch item.role {
			case "assistant":
				label = "Assistant"
			case "tool":
				label = "Tool"
			}
			promptText.WriteString(label)
			promptText.WriteString(":\n")
			promptText.WriteString(item.text)
		}
	}

	finalText := strings.TrimSpace(promptText.String())
	if finalText == "" && len(allImages) == 0 {
		return MistralVibeACPPromptRequest{}, &MistralVibeACPError{
			Code:    http.StatusBadRequest,
			Message: "mistral-vibe ACP: request messages contain no text or image content",
		}
	}

	blocks := make([]MistralVibeACPPromptBlock, 0, 1+len(allImages))
	if finalText != "" {
		blocks = append(blocks, MistralVibeACPPromptBlock{
			Type: "text",
			Text: finalText,
		})
	}
	blocks = append(blocks, allImages...)

	return MistralVibeACPPromptRequest{
		Model:        model,
		MaxTokens:    maxTokens,
		Thinking:     thinkingLevel,
		PromptBlocks: blocks,
	}, nil
}

func mapMistralVibeACPThinking(effort string) string {
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "":
		return ""
	case "none", "off", "disabled":
		return "off"
	case "minimal", "low":
		return "low"
	case "medium":
		return "medium"
	case "high":
		return "high"
	case "xhigh", "max":
		return strings.ToLower(strings.TrimSpace(effort))
	default:
		return strings.ToLower(strings.TrimSpace(effort))
	}
}

func extractMistralVibeMessageContent(content ojson.Result) (string, []MistralVibeACPPromptBlock) {
	if !content.Exists() {
		return "", nil
	}
	if content.Type == ojson.String {
		return content.String(), nil
	}
	if !content.IsArray() {
		return "", nil
	}
	var textParts []string
	var images []MistralVibeACPPromptBlock
	for _, part := range content.Array() {
		partType := strings.ToLower(strings.TrimSpace(part.Get("type").String()))
		switch partType {
		case "text", "input_text", "output_text":
			if txt := part.Get("text").String(); txt != "" {
				textParts = append(textParts, txt)
			}
		case "image_url", "input_image":
			rawURL := strings.TrimSpace(part.Get("image_url.url").String())
			if rawURL == "" {
				rawURL = strings.TrimSpace(part.Get("image_url").String())
			}
			if mimeType, data, ok := parseInlineDataImageURL(rawURL); ok {
				images = append(images, MistralVibeACPPromptBlock{
					Type:     "image",
					MimeType: mimeType,
					Data:     data,
				})
			}
		}
	}
	return strings.Join(textParts, "\n"), images
}

func parseInlineDataImageURL(rawURL string) (string, string, bool) {
	if !strings.HasPrefix(rawURL, "data:") {
		return "", "", false
	}
	rest := rawURL[len("data:"):]
	commaIdx := strings.IndexByte(rest, ',')
	if commaIdx <= 0 {
		return "", "", false
	}
	meta := rest[:commaIdx]
	data := strings.TrimSpace(rest[commaIdx+1:])
	if data == "" || !strings.Contains(strings.ToLower(meta), ";base64") {
		return "", "", false
	}
	mimeType := strings.ToLower(strings.TrimSpace(strings.Split(meta, ";")[0]))
	switch mimeType {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
	default:
		return "", "", false
	}
	if _, err := base64.StdEncoding.DecodeString(data); err != nil {
		return "", "", false
	}
	return mimeType, data, true
}

// mistralVibeACPWorkspace holds isolated temp paths for a single vibe-acp request.
type mistralVibeACPWorkspace struct {
	root     string
	vibeHome string
	cwd      string
}

func prepareMistralVibeACPWorkspace(creds MistralVibeCredentials) (*mistralVibeACPWorkspace, func(), error) {
	root, err := os.MkdirTemp("", "cliproxy-vibe-acp-*")
	if err != nil {
		return nil, nil, fmt.Errorf("mistral-vibe ACP: create temp root: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(root)
	}
	if errChmod := os.Chmod(root, 0700); errChmod != nil {
		cleanup()
		return nil, nil, fmt.Errorf("mistral-vibe ACP: chmod temp root: %w", errChmod)
	}

	vibeHome := filepath.Join(root, "home")
	cwd := filepath.Join(root, "cwd")
	if errMk := os.MkdirAll(vibeHome, 0700); errMk != nil {
		cleanup()
		return nil, nil, fmt.Errorf("mistral-vibe ACP: create isolated VIBE_HOME: %w", errMk)
	}
	if errMk := os.MkdirAll(cwd, 0700); errMk != nil {
		cleanup()
		return nil, nil, fmt.Errorf("mistral-vibe ACP: create isolated cwd: %w", errMk)
	}

	if creds.AuthMode == mistralvibe.AuthModeAPIKey {
		authMech := map[string]any{
			"version":   1,
			"mechanism": "api_key",
			"source":    "explicit",
		}
		if errWrite := writePrivateJSONFile(filepath.Join(vibeHome, "auth_mechanism.json"), authMech); errWrite != nil {
			cleanup()
			return nil, nil, errWrite
		}
	} else {
		authMech := map[string]any{
			"version":              1,
			"mechanism":            "oidc",
			"source":               "explicit",
			"ignore_shell_api_key": true,
		}
		if errWrite := writePrivateJSONFile(filepath.Join(vibeHome, "auth_mechanism.json"), authMech); errWrite != nil {
			cleanup()
			return nil, nil, errWrite
		}

		now := float64(time.Now().Unix())
		expiresAt := creds.ExpiresAt
		if expiresAt <= 0 {
			expiresAt = now + 3600
		}
		idTokenExpiresAt := creds.IDTokenExpiresAt
		if idTokenExpiresAt <= 0 {
			idTokenExpiresAt = expiresAt
		}
		accessToken := creds.AccessToken
		if accessToken == "" {
			accessToken = creds.IDToken
		}
		idToken := creds.IDToken
		if idToken == "" {
			idToken = creds.BearerToken
		}
		subject := creds.Subject
		if subject == "" {
			subject = "cliproxyapi-user"
		}

		oidcPayload := map[string]any{
			"version":             1,
			"issuer":              creds.Issuer,
			"client_id":           creds.ClientID,
			"audience":            creds.Audience,
			"subject":             subject,
			"access_token":        accessToken,
			"id_token":            idToken,
			"expires_at":          expiresAt,
			"id_token_expires_at": idTokenExpiresAt,
		}
		if creds.RefreshToken != "" {
			oidcPayload["refresh_token"] = creds.RefreshToken
		} else {
			oidcPayload["refresh_token"] = nil
		}
		if creds.OrganizationID != "" {
			oidcPayload["tenant"] = map[string]any{
				"selection":       "",
				"organization_id": creds.OrganizationID,
				"workspace_id":    creds.WorkspaceID,
			}
		}

		oidcRaw, errMarshal := json.Marshal(oidcPayload)
		if errMarshal != nil {
			cleanup()
			return nil, nil, fmt.Errorf("mistral-vibe ACP: marshal OIDC bundle: %w", errMarshal)
		}
		storeDoc := map[string]any{
			"version": 1,
			"entries": map[string]string{
				mistralVibeOIDCTokenEntry: string(oidcRaw),
			},
		}
		if errWrite := writePrivateJSONFile(filepath.Join(vibeHome, "oidc_tokens.json"), storeDoc); errWrite != nil {
			cleanup()
			return nil, nil, errWrite
		}
	}

	return &mistralVibeACPWorkspace{
		root:     root,
		vibeHome: vibeHome,
		cwd:      cwd,
	}, cleanup, nil
}

func writePrivateJSONFile(path string, value any) error {
	raw, errMarshal := json.Marshal(value)
	if errMarshal != nil {
		return fmt.Errorf("mistral-vibe ACP: marshal %s: %w", filepath.Base(path), errMarshal)
	}
	raw = append(raw, '\n')
	if errWrite := os.WriteFile(path, raw, 0600); errWrite != nil {
		return fmt.Errorf("mistral-vibe ACP: write %s: %w", filepath.Base(path), errWrite)
	}
	return nil
}

func buildMistralVibeACPEnv(cfg *config.Config, auth *cliproxyauth.Auth, creds MistralVibeCredentials, vibeHome, model string) []string {
	stripped := map[string]struct{}{
		"MISTRAL_API_KEY":               {},
		"VIBE_HOME":                     {},
		"VIBE_TOKEN_STORE":              {},
		"VIBE_AUTH_MECHANISM":           {},
		"VIBE_ACTIVE_MODEL":             {},
		"VIBE_DISABLED_TOOLS":           {},
		"VIBE_DISABLED_SKILLS":          {},
		"VIBE_ENABLE_MCP":               {},
		"VIBE_ENABLE_CONNECTORS":        {},
		"VIBE_ENABLE_AUTO_APPROVE":      {},
		"VIBE_OUTSIDE_WORKDIR":          {},
		"VIBE_CLI_OIDC_ORGANIZATION_ID": {},
		"VIBE_CLI_OIDC_WORKSPACE_ID":    {},
	}

	proxyURL := ""
	if auth != nil && strings.TrimSpace(auth.ProxyURL) != "" {
		proxyURL = strings.TrimSpace(auth.ProxyURL)
	} else if cfg != nil && strings.TrimSpace(cfg.ProxyURL) != "" {
		proxyURL = strings.TrimSpace(cfg.ProxyURL)
	}
	if proxyURL != "" {
		stripped["HTTP_PROXY"] = struct{}{}
		stripped["HTTPS_PROXY"] = struct{}{}
		stripped["ALL_PROXY"] = struct{}{}
		stripped["http_proxy"] = struct{}{}
		stripped["https_proxy"] = struct{}{}
		stripped["all_proxy"] = struct{}{}
	}

	baseEnv := os.Environ()
	env := make([]string, 0, len(baseEnv)+16)
	for _, entry := range baseEnv {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := entry[:eq]
		if _, skip := stripped[key]; skip {
			continue
		}
		env = append(env, entry)
	}

	env = append(env,
		"VIBE_HOME="+vibeHome,
		"VIBE_TOKEN_STORE=file",
		"VIBE_DISABLED_TOOLS=[\"*\"]",
		"VIBE_DISABLED_SKILLS=[\"*\"]",
		"VIBE_ENABLE_MCP=false",
		"VIBE_ENABLE_CONNECTORS=false",
		"VIBE_ENABLE_AUTO_APPROVE=false",
		"VIBE_OUTSIDE_WORKDIR=deny",
	)
	if model != "" {
		env = append(env, "VIBE_ACTIVE_MODEL="+model)
	}
	if creds.AuthMode == mistralvibe.AuthModeAPIKey {
		env = append(env,
			"VIBE_AUTH_MECHANISM=api_key",
			"MISTRAL_API_KEY="+creds.BearerToken,
		)
	} else {
		env = append(env, "VIBE_AUTH_MECHANISM=oidc")
	}
	if proxyURL != "" {
		env = append(env,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
		)
	}
	return env
}

// RunMistralVibeACP executes a single prompt turn against an isolated vibe-acp subprocess.
func RunMistralVibeACP(
	ctx context.Context,
	cfg *config.Config,
	auth *cliproxyauth.Auth,
	creds MistralVibeCredentials,
	decision MistralVibeACPDecision,
	promptReq MistralVibeACPPromptRequest,
	callbacks MistralVibeACPCallbacks,
) (MistralVibeACPResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ws, cleanup, errWS := prepareMistralVibeACPWorkspace(creds)
	if errWS != nil {
		return MistralVibeACPResult{}, errWS
	}
	defer cleanup()

	cmd := exec.CommandContext(ctx, decision.Command, decision.Args...)
	cmd.Dir = ws.cwd
	cmd.Env = buildMistralVibeACPEnv(cfg, auth, creds, ws.vibeHome, promptReq.Model)
	cmd.WaitDelay = mistralVibeACPSessionWait

	stdin, errStdin := cmd.StdinPipe()
	if errStdin != nil {
		return MistralVibeACPResult{}, fmt.Errorf("mistral-vibe ACP: stdin pipe: %w", errStdin)
	}
	stdout, errStdout := cmd.StdoutPipe()
	if errStdout != nil {
		return MistralVibeACPResult{}, fmt.Errorf("mistral-vibe ACP: stdout pipe: %w", errStdout)
	}
	stderrBuf := &cappedBuffer{max: mistralVibeACPStrErrCap}
	cmd.Stderr = stderrBuf

	if errStart := cmd.Start(); errStart != nil {
		return MistralVibeACPResult{}, &MistralVibeACPError{
			Code:    http.StatusBadGateway,
			Message: fmt.Sprintf("mistral-vibe ACP: failed to start %s: %v", decision.Command, errStart),
			Cause:   errStart,
		}
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	defer func() {
		_ = stdin.Close()
		select {
		case <-waitDone:
		case <-time.After(mistralVibeACPSessionWait):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	}()

	session := &mistralVibeACPRPC{
		stdin:  stdin,
		reader: bufio.NewReaderSize(stdout, 64*1024),
	}

	// 1. initialize
	if _, errInit := session.call(ctx, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo": map[string]any{
			"name":    "cliproxyapi",
			"version": "1.0.0",
		},
	}, nil); errInit != nil {
		return MistralVibeACPResult{}, wrapACPFailure("initialize", errInit, stderrBuf.String())
	}

	// 2. session/new
	newResp, errNew := session.call(ctx, "session/new", map[string]any{
		"cwd":        ws.cwd,
		"mcpServers": []any{},
	}, nil)
	if errNew != nil {
		return MistralVibeACPResult{}, wrapACPFailure("session/new", errNew, stderrBuf.String())
	}
	sessionID := strings.TrimSpace(ojson.GetBytesNoCopy(newResp, "sessionId").String())
	if sessionID == "" {
		sessionID = strings.TrimSpace(ojson.GetBytesNoCopy(newResp, "session_id").String())
	}
	if sessionID == "" {
		return MistralVibeACPResult{}, &MistralVibeACPError{
			Code:    http.StatusBadGateway,
			Message: "mistral-vibe ACP: session/new returned empty sessionId",
		}
	}

	// 3. session/set_config_option
	if promptReq.Model != "" {
		if _, errModel := session.call(ctx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  "model",
			"value":     promptReq.Model,
		}, nil); errModel != nil {
			return MistralVibeACPResult{}, wrapACPFailure("session/set_config_option(model)", errModel, stderrBuf.String())
		}
	}
	if _, errTurns := session.call(ctx, "session/set_config_option", map[string]any{
		"sessionId": sessionID,
		"configId":  "max_turns",
		"value":     "1",
	}, nil); errTurns != nil {
		log.WithError(errTurns).Debug("mistral-vibe ACP: max_turns config option rejected")
	}
	if promptReq.MaxTokens > 0 {
		if _, errTokens := session.call(ctx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  "max_tokens",
			"value":     strconv.Itoa(promptReq.MaxTokens),
		}, nil); errTokens != nil {
			log.WithError(errTokens).Debug("mistral-vibe ACP: max_tokens config option rejected")
		}
	}
	if promptReq.Thinking != "" {
		if _, errThink := session.call(ctx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  "thinking",
			"value":     promptReq.Thinking,
		}, nil); errThink != nil {
			log.WithError(errThink).Debug("mistral-vibe ACP: thinking config option rejected")
		}
	}

	// 4. session/prompt
	var textBuilder strings.Builder
	var reasoningBuilder strings.Builder
	var cbErr error
	onUpdate := func(line []byte) error {
		update := ojson.GetBytesNoCopy(line, "params.update")
		if !update.Exists() {
			return nil
		}
		kind := strings.TrimSpace(update.Get("sessionUpdate").String())
		if kind == "" {
			kind = strings.TrimSpace(update.Get("session_update").String())
		}
		content := update.Get("content")
		if !content.Exists() || strings.ToLower(strings.TrimSpace(content.Get("type").String())) != "text" {
			return nil
		}
		chunk := content.Get("text").String()
		if chunk == "" {
			return nil
		}
		switch kind {
		case "agent_message_chunk":
			textBuilder.WriteString(chunk)
			if callbacks.OnText != nil {
				if err := callbacks.OnText(chunk); err != nil {
					cbErr = err
					return err
				}
			}
		case "agent_thought_chunk":
			reasoningBuilder.WriteString(chunk)
			if callbacks.OnThought != nil {
				if err := callbacks.OnThought(chunk); err != nil {
					cbErr = err
					return err
				}
			}
		}
		return nil
	}

	promptResp, errPrompt := session.call(ctx, "session/prompt", map[string]any{
		"sessionId": sessionID,
		"prompt":    promptReq.PromptBlocks,
	}, onUpdate)
	if cbErr != nil {
		return MistralVibeACPResult{}, cbErr
	}
	if errPrompt != nil {
		return MistralVibeACPResult{}, wrapACPFailure("session/prompt", errPrompt, stderrBuf.String())
	}

	stopReason := strings.TrimSpace(ojson.GetBytesNoCopy(promptResp, "stopReason").String())
	if stopReason == "" {
		stopReason = strings.TrimSpace(ojson.GetBytesNoCopy(promptResp, "stop_reason").String())
	}
	usage := parseMistralVibeACPUsage(ojson.GetBytesNoCopy(promptResp, "usage"))

	return MistralVibeACPResult{
		Text:         textBuilder.String(),
		Reasoning:    reasoningBuilder.String(),
		FinishReason: mapMistralVibeACPStopReason(stopReason),
		Usage:        usage,
	}, nil
}

type mistralVibeACPRPC struct {
	stdin  io.Writer
	reader *bufio.Reader
	nextID int64
}

func (r *mistralVibeACPRPC) sendJSON(payload any) error {
	raw, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		return errMarshal
	}
	raw = append(raw, '\n')
	_, errWrite := r.stdin.Write(raw)
	return errWrite
}

func (r *mistralVibeACPRPC) call(ctx context.Context, method string, params any, onUpdate func(line []byte) error) ([]byte, error) {
	r.nextID++
	reqID := r.nextID
	if errSend := r.sendJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  method,
		"params":  params,
	}); errSend != nil {
		return nil, errSend
	}

	for {
		if errCtx := ctx.Err(); errCtx != nil {
			return nil, errCtx
		}
		line, errRead := r.reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && trimmed[0] == '{' && ojson.ValidBytes(trimmed) {
				idRes := ojson.GetBytesNoCopy(trimmed, "id")
				methodRes := ojson.GetBytesNoCopy(trimmed, "method")

				// Server -> client request (both id and method present)
				if idRes.Exists() && methodRes.Exists() && methodRes.String() != "" {
					if errReply := r.handleServerRequest(idRes, methodRes.String()); errReply != nil {
						return nil, errReply
					}
					continue
				}

				// Server -> client notification (method present, no id)
				if !idRes.Exists() && methodRes.Exists() {
					if methodRes.String() == "session/update" && onUpdate != nil {
						if errCB := onUpdate(trimmed); errCB != nil {
							return nil, errCB
						}
					}
					continue
				}

				// Response matching our request ID
				if idRes.Exists() && idRes.Int() == reqID {
					errRes := ojson.GetBytesNoCopy(trimmed, "error")
					if errRes.Exists() && errRes.IsObject() {
						rpcCode := errRes.Get("code").Int()
						rpcMsg := strings.TrimSpace(errRes.Get("message").String())
						if rpcMsg == "" {
							rpcMsg = "unknown JSON-RPC error"
						}
						httpCode := mapMistralVibeACPRPCErrorToHTTP(rpcCode, rpcMsg)
						return nil, &MistralVibeACPError{
							Code:    httpCode,
							Message: fmt.Sprintf("mistral-vibe ACP %s error (%d): %s", method, rpcCode, rpcMsg),
						}
					}
					resultRes := ojson.GetBytesNoCopy(trimmed, "result")
					if resultRes.Exists() {
						return []byte(resultRes.Raw), nil
					}
					return []byte("{}"), nil
				}
			}
		}
		if errRead != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(errRead, io.EOF) {
				return nil, fmt.Errorf("vibe-acp closed stdout before responding to %s", method)
			}
			return nil, errRead
		}
	}
}

func (r *mistralVibeACPRPC) handleServerRequest(idRes ojson.Result, method string) error {
	var idVal any = idRes.Int()
	if idRes.Type == ojson.String {
		idVal = idRes.String()
	}
	if method == "session/request_permission" {
		return r.sendJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      idVal,
			"result": map[string]any{
				"outcome": map[string]any{
					"outcome": "cancelled",
				},
			},
		})
	}
	return r.sendJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      idVal,
		"error": map[string]any{
			"code":    -32601,
			"message": "method not supported",
		},
	})
}

func mapMistralVibeACPRPCErrorToHTTP(rpcCode int64, msg string) int {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "unauthorized"), strings.Contains(lower, "401"), strings.Contains(lower, "authentication"), strings.Contains(lower, "not logged in"):
		return http.StatusUnauthorized
	case strings.Contains(lower, "rate limit"), strings.Contains(lower, "429"), strings.Contains(lower, "quota"), strings.Contains(lower, "budget"):
		return http.StatusTooManyRequests
	case rpcCode == -32600 || rpcCode == -32602:
		return http.StatusBadRequest
	default:
		return http.StatusBadGateway
	}
}

func wrapACPFailure(stage string, err error, stderr string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var acpErr *MistralVibeACPError
	if errors.As(err, &acpErr) {
		return acpErr
	}
	msg := fmt.Sprintf("mistral-vibe ACP %s failed: %v", stage, err)
	if trimmed := strings.TrimSpace(stderr); trimmed != "" {
		msg = fmt.Sprintf("%s (stderr: %s)", msg, sanitizeACPStrErr(trimmed))
	}
	return &MistralVibeACPError{
		Code:    http.StatusBadGateway,
		Message: msg,
		Cause:   err,
	}
}

func sanitizeACPStrErr(raw string) string {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	joined := strings.Join(lines, " | ")
	if len(joined) > 400 {
		joined = joined[len(joined)-400:]
	}
	return joined
}

func parseMistralVibeACPUsage(res ojson.Result) MistralVibeACPUsage {
	if !res.Exists() || !res.IsObject() {
		return MistralVibeACPUsage{}
	}
	readInt := func(camel, snake string) int64 {
		if v := res.Get(camel); v.Exists() {
			return v.Int()
		}
		if v := res.Get(snake); v.Exists() {
			return v.Int()
		}
		return 0
	}
	u := MistralVibeACPUsage{
		InputTokens:      readInt("inputTokens", "input_tokens"),
		OutputTokens:     readInt("outputTokens", "output_tokens"),
		TotalTokens:      readInt("totalTokens", "total_tokens"),
		CachedReadTokens: readInt("cachedReadTokens", "cached_read_tokens"),
	}
	if u.TotalTokens == 0 && (u.InputTokens > 0 || u.OutputTokens > 0) {
		u.TotalTokens = u.InputTokens + u.OutputTokens
	}
	return u
}

func mapMistralVibeACPStopReason(stopReason string) string {
	switch strings.ToLower(strings.TrimSpace(stopReason)) {
	case "max_tokens", "max_turn_requests":
		return "length"
	case "refusal":
		return "content_filter"
	default:
		return "stop"
	}
}

// NewMistralVibeACPCompletionID returns a unique OpenAI-compatible chat completion ID.
func NewMistralVibeACPCompletionID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return "chatcmpl-vibe-" + hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("chatcmpl-vibe-%d", time.Now().UnixNano())
}

// BuildMistralVibeACPChatCompletion constructs a standard OpenAI non-streaming ChatCompletion JSON payload.
func BuildMistralVibeACPChatCompletion(id, model string, res MistralVibeACPResult) []byte {
	doc := ojson.NewDocString("{}")
	_ = doc.Set("id", id)
	_ = doc.Set("object", "chat.completion")
	_ = doc.Set("created", time.Now().Unix())
	_ = doc.Set("model", model)
	_ = doc.Set("choices.0.index", 0)
	_ = doc.Set("choices.0.message.role", "assistant")
	_ = doc.Set("choices.0.message.content", res.Text)
	if res.Reasoning != "" {
		_ = doc.Set("choices.0.message.reasoning_content", res.Reasoning)
	}
	finishReason := res.FinishReason
	if finishReason == "" {
		finishReason = "stop"
	}
	_ = doc.Set("choices.0.finish_reason", finishReason)
	setMistralVibeACPUsageDoc(doc, res.Usage)
	return doc.Bytes()
}

// BuildMistralVibeACPStreamDelta constructs a standard OpenAI streaming chat.completion.chunk payload.
func BuildMistralVibeACPStreamDelta(id, model string, created int64, contentDelta, reasoningDelta string, includeRole bool) []byte {
	doc := ojson.NewDocString("{}")
	_ = doc.Set("id", id)
	_ = doc.Set("object", "chat.completion.chunk")
	_ = doc.Set("created", created)
	_ = doc.Set("model", model)
	_ = doc.Set("choices.0.index", 0)
	if includeRole {
		_ = doc.Set("choices.0.delta.role", "assistant")
	}
	if contentDelta != "" {
		_ = doc.Set("choices.0.delta.content", contentDelta)
	}
	if reasoningDelta != "" {
		_ = doc.Set("choices.0.delta.reasoning_content", reasoningDelta)
	}
	_ = doc.SetRaw("choices.0.finish_reason", "null")
	return doc.Bytes()
}

// BuildMistralVibeACPStreamFinal constructs the final OpenAI streaming chunk carrying finish_reason and usage.
func BuildMistralVibeACPStreamFinal(id, model string, created int64, finishReason string, usage MistralVibeACPUsage) []byte {
	if finishReason == "" {
		finishReason = "stop"
	}
	doc := ojson.NewDocString("{}")
	_ = doc.Set("id", id)
	_ = doc.Set("object", "chat.completion.chunk")
	_ = doc.Set("created", created)
	_ = doc.Set("model", model)
	_ = doc.Set("choices.0.index", 0)
	_ = doc.SetRaw("choices.0.delta", "{}")
	_ = doc.Set("choices.0.finish_reason", finishReason)
	setMistralVibeACPUsageDoc(doc, usage)
	return doc.Bytes()
}

func setMistralVibeACPUsageDoc(doc *ojson.Doc, u MistralVibeACPUsage) {
	if u.InputTokens == 0 && u.OutputTokens == 0 && u.TotalTokens == 0 {
		return
	}
	_ = doc.Set("usage.prompt_tokens", u.InputTokens)
	_ = doc.Set("usage.completion_tokens", u.OutputTokens)
	_ = doc.Set("usage.total_tokens", u.TotalTokens)
	if u.CachedReadTokens > 0 {
		_ = doc.Set("usage.prompt_tokens_details.cached_tokens", u.CachedReadTokens)
	}
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf.Reset()
		b.buf.Write(p[len(p)-b.max:])
		return len(p), nil
	}
	if b.buf.Len()+len(p) > b.max {
		overflow := b.buf.Len() + len(p) - b.max
		b.buf.Next(overflow)
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
