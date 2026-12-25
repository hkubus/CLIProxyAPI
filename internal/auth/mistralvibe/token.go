package mistralvibe

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
)

// TokenStorage persists Mistral Vibe OIDC or API key credentials to disk.
type TokenStorage struct {
	Type           string `json:"type"`
	AuthMode       string `json:"auth_mode,omitempty"`
	IDToken        string `json:"id_token,omitempty"`
	AccessToken    string `json:"access_token,omitempty"`
	RefreshToken   string `json:"refresh_token,omitempty"`
	APIKey         string `json:"api_key,omitempty"`
	TokenType      string `json:"token_type,omitempty"`
	Scope          string `json:"scope,omitempty"`
	Issuer         string `json:"issuer,omitempty"`
	ClientID       string `json:"client_id,omitempty"`
	Audience       string `json:"audience,omitempty"`
	BaseURL        string `json:"base_url,omitempty"`
	Subject        string `json:"subject,omitempty"`
	Email          string `json:"email,omitempty"`
	OrganizationID string `json:"organization_id,omitempty"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
	Expired        string `json:"expired,omitempty"`
	IDTokenExpired string `json:"id_token_expired,omitempty"`
	LastRefresh    string `json:"last_refresh,omitempty"`

	metadata map[string]any
}

// SetMetadata attaches additional non-struct metadata fields preserved during serialization.
func (s *TokenStorage) SetMetadata(meta map[string]any) {
	if s == nil {
		return
	}
	s.metadata = meta
}

// SaveTokenToFile serializes the token storage to a JSON file with 0600 permissions.
func (s *TokenStorage) SaveTokenToFile(authFilePath string) error {
	if s == nil {
		return fmt.Errorf("mistral-vibe: token storage is nil")
	}
	misc.LogSavingCredentials(authFilePath)
	if s.Type == "" {
		s.Type = ProviderID
	}
	if err := os.MkdirAll(filepath.Dir(authFilePath), 0700); err != nil {
		return fmt.Errorf("mistral-vibe: failed to create auth directory: %w", err)
	}

	payload := make(map[string]any)
	for k, v := range s.metadata {
		payload[k] = v
	}
	raw, errMarshal := json.Marshal(s)
	if errMarshal != nil {
		return fmt.Errorf("mistral-vibe: failed to marshal token storage: %w", errMarshal)
	}
	var fields map[string]any
	if errUnmarshal := json.Unmarshal(raw, &fields); errUnmarshal != nil {
		return fmt.Errorf("mistral-vibe: failed to decode token storage fields: %w", errUnmarshal)
	}
	for k, v := range fields {
		payload[k] = v
	}
	out, errOut := json.MarshalIndent(payload, "", "  ")
	if errOut != nil {
		return fmt.Errorf("mistral-vibe: failed to format token storage: %w", errOut)
	}

	f, errCreate := os.OpenFile(authFilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if errCreate != nil {
		return fmt.Errorf("mistral-vibe: failed to create token file: %w", errCreate)
	}
	defer func() {
		_ = f.Close()
	}()
	if _, errWrite := f.Write(out); errWrite != nil {
		return fmt.Errorf("mistral-vibe: failed to write token file: %w", errWrite)
	}
	return nil
}

// IDTokenClaims holds the subset of JWT claims extracted from a Mistral OIDC ID token.
type IDTokenClaims struct {
	Subject   string
	Email     string
	Name      string
	ExpiresAt time.Time
	IssuedAt  time.Time
}

// ParseIDTokenClaims decodes the unverified JWT payload segment of an OIDC ID token.
func ParseIDTokenClaims(rawToken string) (*IDTokenClaims, error) {
	trimmed := strings.TrimSpace(rawToken)
	if trimmed == "" {
		return nil, fmt.Errorf("mistral-vibe: id_token is empty")
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 || parts[1] == "" {
		return nil, fmt.Errorf("mistral-vibe: invalid JWT format")
	}
	decoded, errDecode := base64.RawURLEncoding.DecodeString(parts[1])
	if errDecode != nil {
		return nil, fmt.Errorf("mistral-vibe: failed to decode JWT payload: %w", errDecode)
	}
	var payload struct {
		Sub   string  `json:"sub"`
		Email string  `json:"email"`
		Name  string  `json:"name"`
		Exp   float64 `json:"exp"`
		Iat   float64 `json:"iat"`
	}
	if errUnmarshal := json.Unmarshal(decoded, &payload); errUnmarshal != nil {
		return nil, fmt.Errorf("mistral-vibe: failed to parse JWT claims: %w", errUnmarshal)
	}
	claims := &IDTokenClaims{
		Subject: strings.TrimSpace(payload.Sub),
		Email:   strings.TrimSpace(payload.Email),
		Name:    strings.TrimSpace(payload.Name),
	}
	if payload.Exp > 0 {
		claims.ExpiresAt = time.Unix(int64(payload.Exp), 0).UTC()
	}
	if payload.Iat > 0 {
		claims.IssuedAt = time.Unix(int64(payload.Iat), 0).UTC()
	}
	return claims, nil
}

// CredentialFileName builds a safe, deterministic filename for a Mistral Vibe credential.
// Including a short hash of the tenant (organization/workspace) or OIDC subject ensures
// multiple users — and even the same user across different organizations or workspaces —
// never overwrite one another's auth files.
func CredentialFileName(email, subject, orgID, workspaceID string) string {
	email = strings.TrimSpace(email)
	subject = strings.TrimSpace(subject)
	orgID = strings.TrimSpace(orgID)
	workspaceID = strings.TrimSpace(workspaceID)

	identity := ""
	switch {
	case orgID != "" && workspaceID != "":
		identity = orgID + ":" + workspaceID
	case orgID != "":
		identity = orgID
	case subject != "":
		identity = subject
	}

	var hashPart string
	if identity != "" {
		sum := sha256.Sum256([]byte(identity))
		hashPart = fmt.Sprintf("%x", sum[:4])
	}

	if email != "" {
		sanitizedEmail := sanitizeIdentifier(email)
		if sanitizedEmail == "" || len(sanitizedEmail) > 100 {
			sum := sha256.Sum256([]byte(email))
			sanitizedEmail = fmt.Sprintf("user-%x", sum[:6])
		}
		if hashPart != "" {
			return fmt.Sprintf("%s-%s-%s.json", ProviderID, hashPart, sanitizedEmail)
		}
		return fmt.Sprintf("%s-%s.json", ProviderID, sanitizedEmail)
	}
	if hashPart != "" {
		return fmt.Sprintf("%s-%s.json", ProviderID, hashPart)
	}
	return fmt.Sprintf("%s-%d.json", ProviderID, time.Now().UnixMilli())
}

// APIKeyCredentialFileName builds a safe filename for an imported Mistral Vibe API key credential.
func APIKeyCredentialFileName(label, apiKey string) string {
	trimmedLabel := sanitizeIdentifier(strings.TrimSpace(label))
	if trimmedLabel != "" && len(trimmedLabel) <= 120 {
		return fmt.Sprintf("%s-%s.json", ProviderID, trimmedLabel)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(apiKey)))
	return fmt.Sprintf("%s-key-%x.json", ProviderID, sum[:6])
}

func sanitizeIdentifier(raw string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '@' {
			return r
		}
		return '_'
	}, raw)
}
