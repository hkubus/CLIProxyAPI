package synthesizer

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestSynthesizeOpenAICompatibilityMaxConcurrency(t *testing.T) {
	one := 1
	zero := 0
	cfg := &config.Config{OpenAICompatibility: []config.OpenAICompatibility{
		{
			Name:           "adaption",
			BaseURL:        "https://example.invalid",
			MaxConcurrency: 2,
			APIKeyEntries: []config.OpenAICompatibilityAPIKey{
				{APIKey: "key-a"},
				{APIKey: "key-b", MaxConcurrency: &one},
				{APIKey: "key-c", MaxConcurrency: &zero},
			},
		},
		{Name: "fallback", BaseURL: "https://fallback.invalid", MaxConcurrency: 3},
	}}
	rows, err := NewConfigSynthesizer().ConfigCredentials(&SynthesisContext{
		Config:      cfg,
		Now:         time.Now(),
		IDGenerator: NewStableIDGenerator(),
	})
	if err != nil {
		t.Fatalf("ConfigCredentials() error = %v", err)
	}
	got := make(map[string]string)
	for _, row := range rows {
		if row.Family != "openai-compatibility" {
			continue
		}
		key := fmt.Sprintf("%d/%d", row.Index, row.KeyIndex)
		got[key] = row.Auth.Attributes[coreauth.AttributeMaxConcurrency]
	}
	want := map[string]string{"0/0": "2", "0/1": "1", "0/2": "", "1/-1": "3"}
	if len(got) != len(want) {
		t.Fatalf("openai-compatibility auth count = %d, want %d: %v", len(got), len(want), got)
	}
	for key, wantValue := range want {
		if got[key] != wantValue {
			t.Errorf("auth %s max-concurrency = %q, want %q", key, got[key], wantValue)
		}
	}
}

func TestSynthesizeRejectsNegativeMaxConcurrency(t *testing.T) {
	cfg := &config.Config{OpenAICompatibility: []config.OpenAICompatibility{{
		Name:           "adaption",
		BaseURL:        "https://example.invalid",
		MaxConcurrency: -1,
	}}}
	_, err := NewConfigSynthesizer().ConfigCredentials(&SynthesisContext{Config: cfg, Now: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "max-concurrency") {
		t.Fatalf("ConfigCredentials() error = %v, want max-concurrency rejection", err)
	}
}
