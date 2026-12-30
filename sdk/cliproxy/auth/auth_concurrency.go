package auth

import (
	"net/http"
	"sync"
)

// authConcurrencyTracker counts in-flight executions per auth ID so a
// credential's max-concurrency cap can be enforced during selection and
// execution. It is process-wide and keyed by the stable auth ID, so cloned
// Auth values that share an ID share one counter.
type authConcurrencyTracker struct {
	mu     sync.Mutex
	counts map[string]int
}

// globalAuthConcurrency is the process-wide per-auth in-flight counter used for
// max-concurrency enforcement on the standalone (non-Home) execution path.
var globalAuthConcurrency = &authConcurrencyTracker{counts: make(map[string]int)}

// inFlight returns the current in-flight execution count for authID.
func (t *authConcurrencyTracker) inFlight(authID string) int {
	if t == nil || authID == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.counts[authID]
}

// tryAcquire atomically increments the in-flight count for authID when it is
// below cap. A non-positive cap means unlimited and always succeeds without
// recording. It reports whether the slot was acquired.
func (t *authConcurrencyTracker) tryAcquire(authID string, cap int) bool {
	if authID == "" || cap <= 0 {
		return true
	}
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.counts[authID] >= cap {
		return false
	}
	t.counts[authID]++
	return true
}

// release decrements the in-flight count for authID, never going below zero.
func (t *authConcurrencyTracker) release(authID string) {
	if t == nil || authID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if next := t.counts[authID] - 1; next > 0 {
		t.counts[authID] = next
	} else {
		delete(t.counts, authID)
	}
}

// authMaxConcurrency returns the effective max-concurrency cap for an auth.
// 0 means unlimited.
func authMaxConcurrency(auth *Auth) int {
	if auth == nil {
		return 0
	}
	return CandidateMaxConcurrency(auth.Attributes)
}

// authConcurrencyInFlight returns the current in-flight count for an auth.
func authConcurrencyInFlight(auth *Auth) int {
	if auth == nil {
		return 0
	}
	return globalAuthConcurrency.inFlight(auth.ID)
}

// authConcurrencyCapped reports whether auth is currently at or above its
// max-concurrency cap. Auth with no cap (0) is never capped.
func authConcurrencyCapped(auth *Auth) bool {
	cap := authMaxConcurrency(auth)
	if cap <= 0 {
		return false
	}
	return globalAuthConcurrency.inFlight(auth.ID) >= cap
}

// newAuthConcurrencyBusyError returns a clean, retryable busy error used when
// every candidate credential for a model is at its max-concurrency cap.
func newAuthConcurrencyBusyError(model, provider string) *Error {
	return &Error{
		Code:       "credential_concurrency_exceeded",
		Message:    "all candidate credentials are at their max-concurrency cap",
		Retryable:  true,
		HTTPStatus: http.StatusTooManyRequests,
	}
}
