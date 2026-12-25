package helps

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// MistralVibeCredentials holds resolved transport credentials for a Mistral Vibe auth record.
type MistralVibeCredentials struct {
	BaseURL          string
	BearerToken      string
	IDToken          string
	AccessToken      string
	RefreshToken     string
	APIKey           string
	Subject          string
	OrganizationID   string
	WorkspaceID      string
	AuthMode         string
	Issuer           string
	ClientID         string
	Audience         string
	ExpiresAt        float64
	IDTokenExpiresAt float64
}

// ResolveMistralVibeCredentials extracts the effective API endpoint, bearer token,
// OIDC token bundle fields, and tenant headers from a Mistral Vibe Auth record.
func ResolveMistralVibeCredentials(auth *cliproxyauth.Auth) MistralVibeCredentials {
	creds := MistralVibeCredentials{
		BaseURL:  mistralvibe.DefaultAPIBaseURL,
		AuthMode: mistralvibe.AuthModeOIDC,
		Issuer:   mistralvibe.DefaultIssuer,
		ClientID: mistralvibe.DefaultClientID,
		Audience: mistralvibe.DefaultAudience,
	}
	if auth == nil {
		return creds
	}

	readMeta := func(key string) string {
		if auth.Metadata != nil {
			if v, ok := auth.Metadata[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		if auth.Attributes != nil {
			if v := strings.TrimSpace(auth.Attributes[key]); v != "" {
				return v
			}
		}
		return ""
	}

	var expiredStr, idTokenExpiredStr string
	if ts, ok := auth.Storage.(*mistralvibe.TokenStorage); ok && ts != nil {
		if strings.TrimSpace(ts.BaseURL) != "" {
			creds.BaseURL = strings.TrimRight(strings.TrimSpace(ts.BaseURL), "/")
		}
		if strings.TrimSpace(ts.AuthMode) != "" {
			creds.AuthMode = strings.ToLower(strings.TrimSpace(ts.AuthMode))
		}
		if strings.TrimSpace(ts.Issuer) != "" {
			creds.Issuer = strings.TrimRight(strings.TrimSpace(ts.Issuer), "/")
		}
		if strings.TrimSpace(ts.ClientID) != "" {
			creds.ClientID = strings.TrimSpace(ts.ClientID)
		}
		if strings.TrimSpace(ts.Audience) != "" {
			creds.Audience = strings.TrimRight(strings.TrimSpace(ts.Audience), "/")
		}
		creds.IDToken = strings.TrimSpace(ts.IDToken)
		creds.AccessToken = strings.TrimSpace(ts.AccessToken)
		creds.RefreshToken = strings.TrimSpace(ts.RefreshToken)
		creds.APIKey = strings.TrimSpace(ts.APIKey)
		creds.Subject = strings.TrimSpace(ts.Subject)
		creds.OrganizationID = strings.TrimSpace(ts.OrganizationID)
		creds.WorkspaceID = strings.TrimSpace(ts.WorkspaceID)
		expiredStr = strings.TrimSpace(ts.Expired)
		idTokenExpiredStr = strings.TrimSpace(ts.IDTokenExpired)
	}

	if v := readMeta("base_url"); v != "" {
		creds.BaseURL = strings.TrimRight(v, "/")
	}
	if v := readMeta("auth_mode"); v != "" {
		creds.AuthMode = strings.ToLower(v)
	}
	if v := readMeta("issuer"); v != "" {
		creds.Issuer = strings.TrimRight(v, "/")
	}
	if v := readMeta("client_id"); v != "" {
		creds.ClientID = v
	}
	if v := readMeta("audience"); v != "" {
		creds.Audience = strings.TrimRight(v, "/")
	}
	if v := readMeta("id_token"); v != "" {
		creds.IDToken = v
	}
	if v := readMeta("access_token"); v != "" {
		creds.AccessToken = v
	}
	if v := readMeta("refresh_token"); v != "" {
		creds.RefreshToken = v
	}
	if v := readMeta("api_key"); v != "" {
		creds.APIKey = v
	}
	if v := readMeta("subject"); v != "" {
		creds.Subject = v
	}
	if v := readMeta("organization_id"); v != "" {
		creds.OrganizationID = v
	}
	if v := readMeta("workspace_id"); v != "" {
		creds.WorkspaceID = v
	}
	if v := readMeta("expired"); v != "" {
		expiredStr = v
	}
	if v := readMeta("id_token_expired"); v != "" {
		idTokenExpiredStr = v
	}

	if creds.AuthMode == mistralvibe.AuthModeAPIKey || (creds.IDToken == "" && creds.AccessToken == "" && creds.APIKey != "") {
		creds.AuthMode = mistralvibe.AuthModeAPIKey
		creds.BearerToken = creds.APIKey
		creds.OrganizationID = ""
		creds.WorkspaceID = ""
		return creds
	}

	creds.AuthMode = mistralvibe.AuthModeOIDC
	if creds.IDToken != "" {
		creds.BearerToken = creds.IDToken
	} else {
		creds.BearerToken = creds.AccessToken
	}

	if expiredStr != "" {
		if ts, err := time.Parse(time.RFC3339, expiredStr); err == nil {
			creds.ExpiresAt = float64(ts.Unix())
		}
	}
	if idTokenExpiredStr != "" {
		if ts, err := time.Parse(time.RFC3339, idTokenExpiredStr); err == nil {
			creds.IDTokenExpiresAt = float64(ts.Unix())
		}
	}
	if creds.IDToken != "" && (creds.Subject == "" || creds.IDTokenExpiresAt == 0) {
		if claims, err := mistralvibe.ParseIDTokenClaims(creds.IDToken); err == nil && claims != nil {
			if creds.Subject == "" && claims.Subject != "" {
				creds.Subject = claims.Subject
			}
			if creds.IDTokenExpiresAt == 0 && !claims.ExpiresAt.IsZero() {
				creds.IDTokenExpiresAt = float64(claims.ExpiresAt.Unix())
			}
		}
	}
	if creds.ExpiresAt == 0 {
		creds.ExpiresAt = creds.IDTokenExpiresAt
	}
	return creds
}

// ResolveMistralVibeChatURL returns the full chat completions URL for a Mistral Vibe credential.
func ResolveMistralVibeChatURL(baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = mistralvibe.DefaultAPIBaseURL
	}
	if strings.HasSuffix(trimmed, "/chat/completions") {
		return trimmed
	}
	return trimmed + "/chat/completions"
}

// NormalizeMistralVibeModel strips an optional mistral-vibe/ provider prefix from a model ID.
func NormalizeMistralVibeModel(model string) string {
	trimmed := strings.TrimSpace(model)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mistral-vibe/") {
		return strings.TrimSpace(trimmed[len("mistral-vibe/"):])
	}
	return trimmed
}

// ApplyMistralVibeHeaders sets the headers a Mistral Vibe request carries: the
// bearer credential, the OIDC tenant ids, an Accept matching stream, and the Vibe
// User-Agent. Client headers win over the default User-Agent only.
func ApplyMistralVibeHeaders(r *http.Request, creds MistralVibeCredentials, stream bool, clientHeaders http.Header) {
	r.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(creds.BearerToken) != "" {
		r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(creds.BearerToken))
	}
	if creds.AuthMode == mistralvibe.AuthModeOIDC {
		if strings.TrimSpace(creds.OrganizationID) != "" {
			r.Header.Set(mistralvibe.HeaderOrganizationID, strings.TrimSpace(creds.OrganizationID))
		}
		if strings.TrimSpace(creds.WorkspaceID) != "" {
			r.Header.Set(mistralvibe.HeaderWorkspaceID, strings.TrimSpace(creds.WorkspaceID))
		}
	}
	if stream {
		r.Header.Set("Accept", "text/event-stream")
	} else {
		r.Header.Set("Accept", "application/json")
	}
	misc.EnsureHeader(r.Header, util.ResolveClientHeaders(r, clientHeaders), "User-Agent", mistralvibe.DefaultUserAgent)
}

// NormalizeMistralVibeRequestDoc normalizes an OpenAI-format chat completion payload
// for Mistral's Chat Completions wire contract before user payload rules run.
func NormalizeMistralVibeRequestDoc(doc *ojson.Doc) {
	if doc == nil || doc.Len() == 0 {
		return
	}

	// Mistral uses max_tokens rather than OpenAI's max_completion_tokens.
	NormalizeOpenAIMaxTokensDoc(doc, false)

	// Strip OpenAI-specific fields rejected by Mistral's strict schema validator.
	for _, field := range []string{"stream_options", "store", "service_tier", "prompt_cache_key"} {
		if doc.Get(field).Exists() {
			_ = doc.Delete(field)
		}
	}

	reasoningEffort := strings.ToLower(strings.TrimSpace(doc.Get("reasoning_effort").String()))
	replayReasoning := reasoningEffort != "" && reasoningEffort != "none"

	messages := doc.Get("messages")
	if !messages.Exists() || !messages.IsArray() {
		return
	}
	for idx, msg := range messages.Array() {
		role := strings.ToLower(strings.TrimSpace(msg.Get("role").String()))
		if role == "developer" {
			_ = doc.Set(fmt.Sprintf("messages.%d.role", idx), "system")
		}
		if role == "assistant" {
			rc := msg.Get("reasoning_content")
			if rc.Exists() {
				reasoningText := rc.String()
				if replayReasoning && strings.TrimSpace(reasoningText) != "" {
					chunks := make([]map[string]any, 0, 2)
					chunks = append(chunks, map[string]any{
						"type": "thinking",
						"thinking": []map[string]any{
							{"type": "text", "text": reasoningText},
						},
					})
					existingContent := msg.Get("content")
					if existingContent.Type == ojson.String && existingContent.String() != "" {
						chunks = append(chunks, map[string]any{
							"type": "text",
							"text": existingContent.String(),
						})
					} else if existingContent.IsArray() {
						for _, part := range existingContent.Array() {
							var decoded map[string]any
							if json.Unmarshal([]byte(part.Raw), &decoded) == nil && decoded != nil {
								chunks = append(chunks, decoded)
							}
						}
					}
					if rawChunks, errMarshal := json.Marshal(chunks); errMarshal == nil {
						_ = doc.SetRawBytes(fmt.Sprintf("messages.%d.content", idx), rawChunks)
					}
				}
				_ = doc.Delete(fmt.Sprintf("messages.%d.reasoning_content", idx))
			}
		}
	}
}

// NormalizeMistralVibeResponse normalizes Mistral's structured array content
// (mixing "thinking" and "text" chunks) into standard OpenAI string content + reasoning_content.
func NormalizeMistralVibeResponse(data []byte) []byte {
	return normalizeMistralVibeChoicesPayload(data, "message")
}

// NormalizeMistralVibeStreamChunk normalizes a Mistral SSE data payload whose delta.content
// may be an array of "thinking" and "text" chunks into standard OpenAI string delta.content + delta.reasoning_content.
func NormalizeMistralVibeStreamChunk(payload []byte) []byte {
	return normalizeMistralVibeChoicesPayload(payload, "delta")
}

func normalizeMistralVibeChoicesPayload(data []byte, containerKey string) []byte {
	if len(data) == 0 || !ojson.ValidBytes(data) {
		return data
	}
	doc := ojson.NewDoc(data)
	choices := doc.Get("choices")
	if !choices.Exists() || !choices.IsArray() {
		return data
	}

	mutated := false
	for idx, choice := range choices.Array() {
		container := choice.Get(containerKey)
		if !container.Exists() || !container.IsObject() {
			continue
		}
		content := container.Get("content")
		if !content.Exists() || !content.IsArray() {
			continue
		}

		var textBuilder strings.Builder
		var thinkingBuilder strings.Builder
		for _, chunk := range content.Array() {
			chunkType := strings.ToLower(strings.TrimSpace(chunk.Get("type").String()))
			switch chunkType {
			case "text":
				textBuilder.WriteString(chunk.Get("text").String())
			case "thinking":
				thinkingItems := chunk.Get("thinking")
				if thinkingItems.IsArray() {
					for _, item := range thinkingItems.Array() {
						if item.Type == ojson.String {
							thinkingBuilder.WriteString(item.String())
						} else if txt := item.Get("text"); txt.Exists() {
							thinkingBuilder.WriteString(txt.String())
						}
					}
				} else if thinkingItems.Type == ojson.String {
					thinkingBuilder.WriteString(thinkingItems.String())
				}
			}
		}

		prefix := fmt.Sprintf("choices.%d.%s", idx, containerKey)
		textVal := textBuilder.String()
		thinkingVal := thinkingBuilder.String()
		if thinkingVal != "" {
			if existing := container.Get("reasoning_content").String(); existing != "" {
				thinkingVal = existing + thinkingVal
			}
			_ = doc.Set(prefix+".reasoning_content", thinkingVal)
		}
		if textVal != "" {
			_ = doc.Set(prefix+".content", textVal)
		} else {
			_ = doc.SetRaw(prefix+".content", "null")
		}
		mutated = true
	}

	if !mutated {
		return data
	}
	return doc.Bytes()
}
