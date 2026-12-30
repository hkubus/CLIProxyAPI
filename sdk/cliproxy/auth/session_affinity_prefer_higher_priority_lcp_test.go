package auth

import (
	"fmt"
	"net/http"
	"testing"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// lcpPreferHigherPriorityTurn builds a fresh set of options for one conversation
// turn. Each turn extends the previous payload so the LCP prefix matcher can
// re-identify the session without any explicit session id metadata.
func lcpPreferHigherPriorityTurn(scope, payload string) cliproxyexecutor.Options {
	return cliproxyexecutor.Options{
		SourceFormat:    sdktranslator.FormatOpenAI,
		OriginalRequest: []byte(payload),
		Metadata: map[string]any{
			cliproxyexecutor.CallerScopeMetadataKey: scope,
		},
	}
}

func TestSessionAffinityPreferHigherPriorityLCPRecovery(t *testing.T) {
	for _, prefer := range []bool{false, true} {
		t.Run(fmt.Sprintf("prefer=%t", prefer), func(t *testing.T) {
			provider := fmt.Sprintf("affinity-prefer-lcp-%t", prefer)
			model := provider + "-model"
			high := &Auth{ID: provider + "-high", Attributes: map[string]string{"priority": "10"}}
			low := &Auth{ID: provider + "-low", Attributes: map[string]string{"priority": "0"}}
			manager := newPreferHigherPriorityTestManager(t, provider, model, prefer, high, low)
			scope := provider + "-scope"

			turn1 := lcpPreferHigherPriorityTurn(scope, `{"messages":[{"role":"system","content":"sys-lcp"},{"role":"user","content":"turn-1"}]}`)
			if got := preferHigherPriorityPick(t, manager, provider, model, turn1); got.ID != high.ID {
				t.Fatalf("turn 1 pick = %q, want %q", got.ID, high.ID)
			}
			lcpSessionID, _ := turn1.Metadata[cliproxyexecutor.LCPAffinitySessionIDMetadataKey].(string)
			if lcpSessionID == "" {
				t.Fatal("turn 1 did not populate LCPAffinitySessionIDMetadataKey, LCP path not exercised")
			}

			manager.MarkResult(t.Context(), Result{
				AuthID: high.ID, Provider: provider, Model: model, Success: false,
				Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "quota"},
			})

			turn2 := lcpPreferHigherPriorityTurn(scope, `{"messages":[{"role":"system","content":"sys-lcp"},{"role":"user","content":"turn-1"},{"role":"assistant","content":"reply-1"},{"role":"user","content":"turn-2"}]}`)
			if got := preferHigherPriorityPick(t, manager, provider, model, turn2); got.ID != low.ID {
				t.Fatalf("turn 2 failover pick = %q, want %q", got.ID, low.ID)
			}
			if id, _ := turn2.Metadata[cliproxyexecutor.LCPAffinitySessionIDMetadataKey].(string); id == "" {
				t.Fatal("turn 2 did not populate LCPAffinitySessionIDMetadataKey, LCP path not exercised")
			}

			expireSessionAffinityPriorityModelCooldown(t, manager, high.ID, model)

			turn3 := lcpPreferHigherPriorityTurn(scope, `{"messages":[{"role":"system","content":"sys-lcp"},{"role":"user","content":"turn-1"},{"role":"assistant","content":"reply-1"},{"role":"user","content":"turn-2"},{"role":"assistant","content":"reply-2"},{"role":"user","content":"turn-3"}]}`)
			want := low.ID
			if prefer {
				want = high.ID
			}
			if got := preferHigherPriorityPick(t, manager, provider, model, turn3); got.ID != want {
				t.Fatalf("turn 3 recovery pick = %q, want %q", got.ID, want)
			}

			// The binding must have been updated (or preserved) by turn 3, so the
			// next turn keeps the same auth instead of flapping.
			turn4 := lcpPreferHigherPriorityTurn(scope, `{"messages":[{"role":"system","content":"sys-lcp"},{"role":"user","content":"turn-1"},{"role":"assistant","content":"reply-1"},{"role":"user","content":"turn-2"},{"role":"assistant","content":"reply-2"},{"role":"user","content":"turn-3"},{"role":"assistant","content":"reply-3"},{"role":"user","content":"turn-4"}]}`)
			if got := preferHigherPriorityPick(t, manager, provider, model, turn4); got.ID != want {
				t.Fatalf("turn 4 sticky pick = %q, want %q", got.ID, want)
			}
		})
	}
}
