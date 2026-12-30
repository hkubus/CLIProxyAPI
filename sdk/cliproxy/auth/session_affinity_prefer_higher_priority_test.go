package auth

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func newPreferHigherPriorityTestManager(t *testing.T, provider, model string, prefer bool, auths ...*Auth) *Manager {
	t.Helper()
	manager := NewManager(nil, nil, nil)
	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback:             &RoundRobinSelector{},
		TTL:                  time.Hour,
		PreferHigherPriority: prefer,
	})
	t.Cleanup(affinity.Stop)
	manager.SetSelector(affinity)
	manager.RegisterExecutor(schedulerTestExecutor{provider: provider})
	for _, auth := range auths {
		auth.Provider = provider
		auth.Status = StatusActive
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
		if _, err := manager.Register(WithSkipPersist(t.Context()), auth); err != nil {
			t.Fatalf("Register(%s): %v", auth.ID, err)
		}
	}
	return manager
}

func preferHigherPriorityPick(t *testing.T, manager *Manager, provider, model string, opts cliproxyexecutor.Options) *Auth {
	t.Helper()
	auth, _, err := manager.pickNext(t.Context(), provider, model, opts, nil)
	if err != nil {
		t.Fatalf("pickNext() error = %v", err)
	}
	if auth == nil {
		t.Fatal("pickNext() returned nil auth")
	}
	return auth
}

func TestSessionAffinityPreferHigherPriorityCooldownRecovery(t *testing.T) {
	for _, prefer := range []bool{false, true} {
		t.Run(fmt.Sprintf("prefer=%t", prefer), func(t *testing.T) {
			provider := fmt.Sprintf("affinity-prefer-cooldown-%t", prefer)
			model := provider + "-model"
			high := &Auth{ID: provider + "-high", Attributes: map[string]string{"priority": "10"}}
			low := &Auth{ID: provider + "-low", Attributes: map[string]string{"priority": "0"}}
			manager := newPreferHigherPriorityTestManager(t, provider, model, prefer, high, low)
			opts := cliproxyexecutor.Options{Metadata: map[string]any{
				cliproxyexecutor.DerivedSessionIDMetadataKey: "stable-session",
			}}

			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != high.ID {
				t.Fatalf("cold pick = %q, want %q", got.ID, high.ID)
			}
			manager.MarkResult(t.Context(), Result{
				AuthID: high.ID, Provider: provider, Model: model, Success: false,
				Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "quota"},
			})
			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != low.ID {
				t.Fatalf("failover pick = %q, want %q", got.ID, low.ID)
			}

			expireSessionAffinityPriorityModelCooldown(t, manager, high.ID, model)
			want := low.ID
			if prefer {
				want = high.ID
			}
			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != want {
				t.Fatalf("recovery pick = %q, want %q", got.ID, want)
			}
			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != want {
				t.Fatalf("updated binding pick = %q, want %q", got.ID, want)
			}
		})
	}
}

func TestSessionAffinityPreferHigherPriorityConcurrencySlotRecovery(t *testing.T) {
	for _, prefer := range []bool{false, true} {
		t.Run(fmt.Sprintf("prefer=%t", prefer), func(t *testing.T) {
			provider := fmt.Sprintf("affinity-prefer-slot-%t", prefer)
			model := provider + "-model"
			high := &Auth{ID: provider + "-high", Attributes: map[string]string{
				"priority":              "10",
				AttributeMaxConcurrency: "1",
			}}
			low := &Auth{ID: provider + "-low", Attributes: map[string]string{"priority": "0"}}
			manager := newPreferHigherPriorityTestManager(t, provider, model, prefer, high, low)
			opts := cliproxyexecutor.Options{Metadata: map[string]any{
				cliproxyexecutor.DerivedSessionIDMetadataKey: "stable-session",
			}}

			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != high.ID {
				t.Fatalf("cold pick = %q, want %q", got.ID, high.ID)
			}
			if !globalAuthConcurrency.tryAcquire(high.ID, 1) {
				t.Fatal("failed to acquire test slot")
			}
			acquired := true
			t.Cleanup(func() {
				if acquired {
					globalAuthConcurrency.release(high.ID)
				}
			})
			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != low.ID {
				t.Fatalf("busy pick = %q, want %q", got.ID, low.ID)
			}

			globalAuthConcurrency.release(high.ID)
			acquired = false
			want := low.ID
			if prefer {
				want = high.ID
			}
			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != want {
				t.Fatalf("slot recovery pick = %q, want %q", got.ID, want)
			}
			if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != want {
				t.Fatalf("updated binding pick = %q, want %q", got.ID, want)
			}
		})
	}
}

func TestSessionAffinityPreferHigherPriorityPreservesSameTierStickiness(t *testing.T) {
	provider := "affinity-prefer-same-tier"
	model := provider + "-model"
	first := &Auth{ID: provider + "-a", Attributes: map[string]string{"priority": "10"}}
	second := &Auth{ID: provider + "-b", Attributes: map[string]string{"priority": "10"}}
	manager := newPreferHigherPriorityTestManager(t, provider, model, true, first, second)
	opts := cliproxyexecutor.Options{Metadata: map[string]any{
		cliproxyexecutor.DerivedSessionIDMetadataKey: "stable-session",
	}}

	if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != first.ID {
		t.Fatalf("cold pick = %q, want %q", got.ID, first.ID)
	}
	if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != first.ID {
		t.Fatalf("same-tier sticky pick = %q, want %q", got.ID, first.ID)
	}
	manager.MarkResult(t.Context(), Result{
		AuthID: first.ID, Provider: provider, Model: model, Success: false,
		Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "quota"},
	})
	if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != second.ID {
		t.Fatalf("same-tier failover pick = %q, want %q", got.ID, second.ID)
	}
	expireSessionAffinityPriorityModelCooldown(t, manager, first.ID, model)
	if got := preferHigherPriorityPick(t, manager, provider, model, opts); got.ID != second.ID {
		t.Fatalf("same-tier recovery pick = %q, want %q", got.ID, second.ID)
	}
}
