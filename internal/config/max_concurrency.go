package config

import "fmt"

// ValidateCredentialMaxConcurrency validates one optional config max-concurrency
// value. Negative values are rejected; zero means unlimited.
func ValidateCredentialMaxConcurrency(maxConcurrency int) error {
	if maxConcurrency < 0 {
		return fmt.Errorf("max-concurrency must be >= 0")
	}
	return nil
}

// ValidateCredentialMaxConcurrencyOverride validates one optional per-key
// max-concurrency override. Nil inherits the provider value.
func ValidateCredentialMaxConcurrencyOverride(maxConcurrency *int) error {
	if maxConcurrency == nil {
		return nil
	}
	return ValidateCredentialMaxConcurrency(*maxConcurrency)
}

// ValidateCredentialMaxConcurrency validates max-concurrency for every
// OpenAI-compatibility provider and per-key override.
func (cfg *Config) ValidateCredentialMaxConcurrency() error {
	if cfg == nil {
		return nil
	}
	for providerIndex := range cfg.OpenAICompatibility {
		provider := &cfg.OpenAICompatibility[providerIndex]
		if errValidate := ValidateCredentialMaxConcurrency(provider.MaxConcurrency); errValidate != nil {
			return fmt.Errorf("openai-compatibility[%d].max-concurrency: %w", providerIndex, errValidate)
		}
		for keyIndex := range provider.APIKeyEntries {
			if errValidate := ValidateCredentialMaxConcurrencyOverride(provider.APIKeyEntries[keyIndex].MaxConcurrency); errValidate != nil {
				return fmt.Errorf("openai-compatibility[%d].api-key-entries[%d].max-concurrency: %w", providerIndex, keyIndex, errValidate)
			}
		}
	}
	return nil
}
