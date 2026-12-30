package config

import (
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
)

const maxConcurrencyLegacyYAML = `routing:
  session-affinity: true
  session-affinity-prefer-higher-priority: true
openai-compatibility:
  - name: adaption
    base-url: https://example.invalid
    max-concurrency: 2
    api-key-entries:
      - api-key: key-a
      - api-key: key-b
        max-concurrency: 1
      - api-key: key-c
        max-concurrency: 0
`

const maxConcurrencyV8YAML = `routing:
  session-affinity: true
  session-affinity-prefer-higher-priority: true
api-keys:
  openai-compatibility:
    - name: adaption
      base-url: https://example.invalid
      max-concurrency: 2
      keys:
        - api-key: key-a
        - api-key: key-b
          max-concurrency: 1
        - api-key: key-c
          max-concurrency: 0
`

const maxConcurrencyJSON = `{"routing":{"session-affinity":true,"session-affinity-prefer-higher-priority":true},"openai-compatibility":[{"name":"adaption","base-url":"https://example.invalid","max-concurrency":2,"api-key-entries":[{"api-key":"key-a"},{"api-key":"key-b","max-concurrency":1},{"api-key":"key-c","max-concurrency":0}]}]}`

func assertMaxConcurrencyConfig(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Routing.SessionAffinityPreferHigherPriority {
		t.Fatal("routing.session-affinity-prefer-higher-priority = false, want true")
	}
	if len(cfg.OpenAICompatibility) != 1 {
		t.Fatalf("len(OpenAICompatibility) = %d, want 1", len(cfg.OpenAICompatibility))
	}
	provider := cfg.OpenAICompatibility[0]
	if provider.MaxConcurrency != 2 {
		t.Fatalf("provider max-concurrency = %d, want 2", provider.MaxConcurrency)
	}
	if len(provider.APIKeyEntries) != 3 {
		t.Fatalf("len(api-key-entries) = %d, want 3", len(provider.APIKeyEntries))
	}
	if provider.APIKeyEntries[0].MaxConcurrency != nil {
		t.Fatalf("unset key max-concurrency = %v, want nil", *provider.APIKeyEntries[0].MaxConcurrency)
	}
	if provider.APIKeyEntries[1].MaxConcurrency == nil || *provider.APIKeyEntries[1].MaxConcurrency != 1 {
		t.Fatalf("key override max-concurrency = %v, want 1", provider.APIKeyEntries[1].MaxConcurrency)
	}
	if provider.APIKeyEntries[2].MaxConcurrency == nil || *provider.APIKeyEntries[2].MaxConcurrency != 0 {
		t.Fatalf("explicit zero max-concurrency = %v, want 0", provider.APIKeyEntries[2].MaxConcurrency)
	}
}

func TestMaxConcurrencyConfigParsingAndClone(t *testing.T) {
	for _, testCase := range []struct {
		name string
		raw  string
	}{
		{name: "legacy yaml", raw: maxConcurrencyLegacyYAML},
		{name: "v8 yaml", raw: maxConcurrencyV8YAML},
		{name: "json", raw: maxConcurrencyJSON},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			cfg, err := ParseConfigBytes([]byte(testCase.raw))
			if err != nil {
				t.Fatalf("ParseConfigBytes() error = %v", err)
			}
			assertMaxConcurrencyConfig(t, cfg)

			cloned := cfg.CloneForRuntime()
			cfg.OpenAICompatibility[0].MaxConcurrency = 99
			*cfg.OpenAICompatibility[0].APIKeyEntries[1].MaxConcurrency = 99
			cfg.Routing.SessionAffinityPreferHigherPriority = false
			assertMaxConcurrencyConfig(t, cloned)
		})
	}
}

func TestMaxConcurrencyConfigV8MigrationRoundTrip(t *testing.T) {
	migrated, _, err := NormalizeConfigLayout([]byte(maxConcurrencyLegacyYAML), true)
	if err != nil {
		t.Fatalf("NormalizeConfigLayout() error = %v", err)
	}
	cfg, err := ParseConfigBytes(migrated)
	if err != nil {
		t.Fatalf("ParseConfigBytes(migrated) error = %v", err)
	}
	assertMaxConcurrencyConfig(t, cfg)
}

func TestMaxConcurrencyConfigRejectsNegativeValues(t *testing.T) {
	for _, testCase := range []struct {
		name string
		raw  string
	}{
		{name: "legacy provider", raw: "openai-compatibility: [{name: adaption, base-url: 'https://example.invalid', max-concurrency: -1}]"},
		{name: "legacy key", raw: "openai-compatibility: [{name: adaption, base-url: 'https://example.invalid', api-key-entries: [{api-key: key-a, max-concurrency: -1}]}]"},
		{name: "v8 provider", raw: "api-keys: {openai-compatibility: [{name: adaption, base-url: 'https://example.invalid', max-concurrency: -1, keys: [{api-key: key-a}]}]}"},
		{name: "v8 key", raw: "api-keys: {openai-compatibility: [{name: adaption, base-url: 'https://example.invalid', keys: [{api-key: key-a, max-concurrency: -1}]}]}"},
		{name: "json key", raw: `{"openai-compatibility":[{"name":"adaption","base-url":"https://example.invalid","api-key-entries":[{"api-key":"key-a","max-concurrency":-1}]}]}`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := ParseConfigBytes([]byte(testCase.raw)); err == nil || !strings.Contains(err.Error(), "max-concurrency") {
				t.Fatalf("ParseConfigBytes() error = %v, want max-concurrency rejection", err)
			}
		})
	}
}

func TestSessionAffinityPreferHigherPriorityJSONDefaultOmitted(t *testing.T) {
	encoded, err := json.Marshal(RoutingConfig{})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(encoded), "session-affinity-prefer-higher-priority") {
		t.Fatalf("default routing JSON contains opt-in field: %s", encoded)
	}
	encoded, err = json.Marshal(RoutingConfig{SessionAffinityPreferHigherPriority: true})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if !strings.Contains(string(encoded), `"session-affinity-prefer-higher-priority":true`) {
		t.Fatalf("enabled routing JSON omits opt-in field: %s", encoded)
	}
}
