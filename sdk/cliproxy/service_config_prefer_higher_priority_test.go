package cliproxy

import (
	"fmt"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestApplyManagerConfigReloadsPreferHigherPriority(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	service := &Service{coreManager: manager}
	cfg := &internalconfig.Config{Routing: internalconfig.RoutingConfig{SessionAffinity: true}}
	if !service.applyManagerConfig(t.Context(), configCommit{cfg: cfg, sequence: 1}) {
		t.Fatal("initial applyManagerConfig failed")
	}
	initial := manager.Selector()

	enabledCfg := cfg.CloneForRuntime()
	enabledCfg.Routing.SessionAffinityPreferHigherPriority = true
	if !service.applyManagerConfig(t.Context(), configCommit{cfg: enabledCfg, sequence: 2}) {
		t.Fatal("enabled applyManagerConfig failed")
	}
	enabled := manager.Selector()
	if initial == enabled {
		t.Fatal("changing session-affinity-prefer-higher-priority did not rebuild the selector")
	}
	if !service.applyManagerConfig(t.Context(), configCommit{cfg: enabledCfg.CloneForRuntime(), sequence: 3}) {
		t.Fatal("unchanged applyManagerConfig failed")
	}
	if enabled != manager.Selector() {
		t.Fatal("unchanged routing config unexpectedly rebuilt the selector")
	}

	disabledCfg := enabledCfg.CloneForRuntime()
	disabledCfg.Routing.SessionAffinityPreferHigherPriority = false
	if !service.applyManagerConfig(t.Context(), configCommit{cfg: disabledCfg, sequence: 4}) {
		t.Fatal("disabled applyManagerConfig failed")
	}
	if enabled == manager.Selector() {
		t.Fatal("disabling session-affinity-prefer-higher-priority did not rebuild the selector")
	}
}

func TestNewRoutingSelectorPreferHigherPriorityBehavior(t *testing.T) {
	for _, prefer := range []bool{false, true} {
		t.Run(fmt.Sprintf("prefer=%t", prefer), func(t *testing.T) {
			provider := fmt.Sprintf("service-prefer-priority-%t", prefer)
			model := provider + "-model"
			state := normalizedRoutingRuntimeState(&internalconfig.Config{Routing: internalconfig.RoutingConfig{
				SessionAffinity:                     true,
				SessionAffinityPreferHigherPriority: prefer,
			}})
			manager := coreauth.NewManager(nil, newRoutingSelector(state), nil)
			manager.RegisterExecutor(noopServiceIssue7431Executor{provider: provider})
			high := &coreauth.Auth{ID: provider + "-high", Provider: provider, Status: coreauth.StatusActive, Attributes: map[string]string{"priority": "10"}}
			low := &coreauth.Auth{ID: provider + "-low", Provider: provider, Status: coreauth.StatusActive, Attributes: map[string]string{"priority": "0"}}
			for _, auth := range []*coreauth.Auth{high, low} {
				registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
				t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
				if _, err := manager.Register(coreauth.WithSkipPersist(t.Context()), auth); err != nil {
					t.Fatalf("Register(%s): %v", auth.ID, err)
				}
			}
			opts := cliproxyexecutor.Options{Metadata: map[string]any{
				cliproxyexecutor.DerivedSessionIDMetadataKey: "stable-session",
			}}
			pick := func() string {
				t.Helper()
				auth, err := manager.SelectAuth(t.Context(), provider, model, opts)
				if err != nil {
					t.Fatalf("SelectAuth() error = %v", err)
				}
				return auth.ID
			}
			if got := pick(); got != high.ID {
				t.Fatalf("cold pick = %q, want %q", got, high.ID)
			}
			if _, _, err := manager.Modify(t.Context(), high.ID, 0, func(auth *coreauth.Auth) error {
				auth.Unavailable = true
				auth.NextRetryAfter = time.Now().Add(time.Hour)
				return nil
			}); err != nil {
				t.Fatalf("Modify(high unavailable): %v", err)
			}
			if got := pick(); got != low.ID {
				t.Fatalf("failover pick = %q, want %q", got, low.ID)
			}
			if _, _, err := manager.Modify(t.Context(), high.ID, 0, func(auth *coreauth.Auth) error {
				auth.Unavailable = false
				auth.NextRetryAfter = time.Time{}
				return nil
			}); err != nil {
				t.Fatalf("Modify(high recovered): %v", err)
			}
			want := low.ID
			if prefer {
				want = high.ID
			}
			if got := pick(); got != want {
				t.Fatalf("recovery pick = %q, want %q", got, want)
			}
		})
	}
}
