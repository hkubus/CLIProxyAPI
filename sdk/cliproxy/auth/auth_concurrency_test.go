package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type blockingConcurrencyStream struct {
	authID  string
	release chan struct{}
	err     error
	once    sync.Once
}

func (s *blockingConcurrencyStream) finish(err error) {
	s.once.Do(func() {
		s.err = err
		close(s.release)
	})
}

type blockingConcurrencyExecutor struct {
	provider      string
	unaryStarted  chan string
	unaryRelease  chan struct{}
	streamStarted chan *blockingConcurrencyStream
	streamPayload []byte
}

func newBlockingConcurrencyExecutor(provider string) *blockingConcurrencyExecutor {
	return &blockingConcurrencyExecutor{
		provider:      provider,
		unaryStarted:  make(chan string, 16),
		unaryRelease:  make(chan struct{}),
		streamStarted: make(chan *blockingConcurrencyStream, 16),
		streamPayload: []byte(`{"type":"response.completed","response":{"status":"completed"}}`),
	}
}

func (e *blockingConcurrencyExecutor) Identifier() string { return e.provider }

func (e *blockingConcurrencyExecutor) Execute(ctx context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.unaryStarted <- auth.ID
	select {
	case <-e.unaryRelease:
		return cliproxyexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
	case <-ctx.Done():
		return cliproxyexecutor.Response{}, ctx.Err()
	}
}

func (e *blockingConcurrencyExecutor) ExecuteStream(ctx context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	chunks := make(chan cliproxyexecutor.StreamChunk, 2)
	chunks <- cliproxyexecutor.StreamChunk{Payload: e.streamPayload}
	control := &blockingConcurrencyStream{authID: auth.ID, release: make(chan struct{})}
	e.streamStarted <- control
	go func() {
		select {
		case <-control.release:
			if control.err != nil {
				chunks <- cliproxyexecutor.StreamChunk{Err: control.err}
			}
		case <-ctx.Done():
		}
		close(chunks)
	}()
	return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *blockingConcurrencyExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (e *blockingConcurrencyExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *blockingConcurrencyExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func newBlockingConcurrencyManager(t *testing.T, provider, model string, executor *blockingConcurrencyExecutor) (*Manager, []*Auth, *Auth) {
	t.Helper()
	manager := NewManager(nil, nil, nil)
	manager.SetRetryConfig(0, 0, 0)
	manager.RegisterExecutor(executor)
	highs := make([]*Auth, 0, 3)
	for i := 0; i < 3; i++ {
		highs = append(highs, &Auth{
			ID:       fmt.Sprintf("%s-high-%d", provider, i),
			Provider: provider,
			Status:   StatusActive,
			Attributes: map[string]string{
				"priority":              "10",
				AttributeMaxConcurrency: "1",
			},
		})
	}
	low := &Auth{ID: provider + "-low", Provider: provider, Status: StatusActive, Attributes: map[string]string{"priority": "0"}}
	for _, auth := range append(highs, low) {
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
		if _, err := manager.Register(WithSkipPersist(t.Context()), auth); err != nil {
			t.Fatalf("Register(%s): %v", auth.ID, err)
		}
		id := auth.ID
		t.Cleanup(func() {
			for i := 0; i < 32 && globalAuthConcurrency.inFlight(id) > 0; i++ {
				globalAuthConcurrency.release(id)
			}
		})
	}
	return manager, highs, low
}

func receiveConcurrencyIDs(t *testing.T, ch <-chan string, count int) []string {
	t.Helper()
	ids := make([]string, 0, count)
	for len(ids) < count {
		select {
		case id := <-ch:
			ids = append(ids, id)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %d executions, got %v", count, ids)
		}
	}
	return ids
}

func receiveConcurrencyStreams(t *testing.T, ch <-chan *blockingConcurrencyStream, count int) []*blockingConcurrencyStream {
	t.Helper()
	controls := make([]*blockingConcurrencyStream, 0, count)
	for len(controls) < count {
		select {
		case control := <-ch:
			controls = append(controls, control)
			t.Cleanup(func() { control.finish(nil) })
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %d streams, got %d", count, len(controls))
		}
	}
	return controls
}

func assertConcurrencyDistribution(t *testing.T, ids []string, highs []*Auth, low *Auth) {
	t.Helper()
	if len(ids) != 4 {
		t.Fatalf("execution count = %d, want 4: %v", len(ids), ids)
	}
	counts := make(map[string]int, len(ids))
	for _, id := range ids {
		counts[id]++
	}
	for _, auth := range highs {
		if counts[auth.ID] != 1 {
			t.Errorf("priority-10 auth %s executions = %d, want 1; all=%v", auth.ID, counts[auth.ID], ids)
		}
	}
	if counts[low.ID] != 1 {
		t.Errorf("priority-0 fallback executions = %d, want 1; all=%v", counts[low.ID], ids)
	}
	if len(counts) != 4 {
		t.Errorf("unexpected auth distribution: %v", counts)
	}
}

func waitForConcurrencyCount(t *testing.T, authID string, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		got := globalAuthConcurrency.inFlight(authID)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("auth %s in-flight count = %d, want %d", authID, got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func assertConcurrencyCooldownFree(t *testing.T, manager *Manager, auths []*Auth, model string) {
	t.Helper()
	for _, auth := range auths {
		current, ok := manager.GetByID(auth.ID)
		if !ok {
			t.Fatalf("GetByID(%s) failed", auth.ID)
		}
		if blocked, reason, _ := isAuthBlockedForModel(current, model, time.Now()); blocked {
			t.Errorf("auth %s unexpectedly blocked after overflow, reason=%v, lastError=%v", auth.ID, reason, current.LastError)
		}
	}
}

func TestMaxConcurrencyExecuteConcurrentOverflowAndRelease(t *testing.T) {
	provider := "max-concurrency-unary"
	model := provider + "-model"
	executor := newBlockingConcurrencyExecutor(provider)
	manager, highs, low := newBlockingConcurrencyManager(t, provider, model, executor)
	ctx := t.Context()
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() {
			_, err := manager.Execute(ctx, []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			errs <- err
		}()
	}
	ids := receiveConcurrencyIDs(t, executor.unaryStarted, 4)
	assertConcurrencyDistribution(t, ids, highs, low)
	close(executor.unaryRelease)
	for i := 0; i < 4; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Errorf("Execute() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for unary executions")
		}
	}
	for _, auth := range append(highs, low) {
		waitForConcurrencyCount(t, auth.ID, 0)
	}
	assertConcurrencyCooldownFree(t, manager, append(highs, low), model)

	if _, err := manager.Execute(ctx, []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("post-release Execute() error = %v", err)
	}
	nextID := receiveConcurrencyIDs(t, executor.unaryStarted, 1)[0]
	if nextID == low.ID {
		t.Fatalf("post-release request used priority-0 fallback %q, want priority-10", nextID)
	}
}

type concurrencyStreamCall struct {
	result *cliproxyexecutor.StreamResult
	err    error
}

func startConcurrencyStreams(manager *Manager, ctx context.Context, provider, model string, count int) <-chan concurrencyStreamCall {
	calls := make(chan concurrencyStreamCall, count)
	for i := 0; i < count; i++ {
		go func() {
			result, err := manager.ExecuteStream(ctx, []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			calls <- concurrencyStreamCall{result: result, err: err}
		}()
	}
	return calls
}

func receiveConcurrencyStreamCalls(t *testing.T, calls <-chan concurrencyStreamCall, count int) []concurrencyStreamCall {
	t.Helper()
	out := make([]concurrencyStreamCall, 0, count)
	for len(out) < count {
		select {
		case call := <-calls:
			if call.err != nil {
				t.Fatalf("ExecuteStream() error = %v", call.err)
			}
			out = append(out, call)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %d stream results, got %d", count, len(out))
		}
	}
	return out
}

func drainConcurrencyStream(call concurrencyStreamCall) []error {
	var errs []error
	for chunk := range call.result.Chunks {
		if chunk.Err != nil {
			errs = append(errs, chunk.Err)
		}
	}
	return errs
}

func TestMaxConcurrencyExecuteStreamConcurrentOverflowAndNormalClose(t *testing.T) {
	provider := "max-concurrency-stream"
	model := provider + "-model"
	executor := newBlockingConcurrencyExecutor(provider)
	manager, highs, low := newBlockingConcurrencyManager(t, provider, model, executor)
	calls := startConcurrencyStreams(manager, t.Context(), provider, model, 4)
	results := receiveConcurrencyStreamCalls(t, calls, 4)
	controls := receiveConcurrencyStreams(t, executor.streamStarted, 4)
	ids := make([]string, 0, len(controls))
	for _, control := range controls {
		ids = append(ids, control.authID)
	}
	assertConcurrencyDistribution(t, ids, highs, low)

	for _, control := range controls {
		control.finish(nil)
	}
	for _, call := range results {
		if errs := drainConcurrencyStream(call); len(errs) > 0 {
			t.Errorf("normal stream close errors = %v", errs)
		}
	}
	for _, auth := range append(highs, low) {
		waitForConcurrencyCount(t, auth.ID, 0)
	}
	assertConcurrencyCooldownFree(t, manager, append(highs, low), model)

	result, err := manager.ExecuteStream(t.Context(), []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
	if err != nil {
		t.Fatalf("post-release ExecuteStream() error = %v", err)
	}
	control := receiveConcurrencyStreams(t, executor.streamStarted, 1)[0]
	if control.authID == low.ID {
		t.Fatalf("post-release stream used priority-0 fallback %q, want priority-10", control.authID)
	}
	control.finish(nil)
	if errs := drainConcurrencyStream(concurrencyStreamCall{result: result}); len(errs) > 0 {
		t.Errorf("post-release stream errors = %v", errs)
	}
	waitForConcurrencyCount(t, control.authID, 0)
}

func TestMaxConcurrencyExecuteStreamReleaseOnCancelAndError(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		cancel bool
	}{
		{name: "cancel", cancel: true},
		{name: "error", cancel: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := "max-concurrency-stream-" + testCase.name
			model := provider + "-model"
			executor := newBlockingConcurrencyExecutor(provider)
			executor.streamPayload = []byte(`{"type":"response.created"}`)
			manager, highs, low := newBlockingConcurrencyManager(t, provider, model, executor)
			ctx := t.Context()
			cancel := func() {}
			if testCase.cancel {
				ctx, cancel = context.WithCancel(ctx)
			}
			t.Cleanup(cancel)

			result, err := manager.ExecuteStream(ctx, []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			if err != nil {
				t.Fatalf("initial ExecuteStream() error = %v", err)
			}
			control := receiveConcurrencyStreams(t, executor.streamStarted, 1)[0]
			waitForConcurrencyCount(t, control.authID, 1)
			if testCase.cancel {
				cancel()
			} else {
				control.finish(errors.New("injected stream failure"))
			}
			_ = drainConcurrencyStream(concurrencyStreamCall{result: result})
			waitForConcurrencyCount(t, control.authID, 0)

			nextResult, err := manager.ExecuteStream(t.Context(), []string{provider}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
			if err != nil {
				t.Fatalf("post-release ExecuteStream() error = %v", err)
			}
			nextControl := receiveConcurrencyStreams(t, executor.streamStarted, 1)[0]
			if nextControl.authID == low.ID {
				t.Fatalf("post-release stream used fallback %q, want priority-10", nextControl.authID)
			}
			foundHigh := false
			for _, auth := range highs {
				if nextControl.authID == auth.ID {
					foundHigh = true
					break
				}
			}
			if !foundHigh {
				t.Fatalf("post-release stream auth = %q, want a priority-10 auth", nextControl.authID)
			}
			nextControl.finish(nil)
			_ = drainConcurrencyStream(concurrencyStreamCall{result: nextResult})
			waitForConcurrencyCount(t, nextControl.authID, 0)
		})
	}
}

func TestMaxConcurrencyAllCandidatesBusyReturnsRetryableError(t *testing.T) {
	provider := "max-concurrency-all-busy"
	model := provider + "-model"
	executor := newBlockingConcurrencyExecutor(provider)
	manager := NewManager(nil, nil, nil)
	manager.RegisterExecutor(executor)
	auth := &Auth{ID: provider + "-high", Provider: provider, Status: StatusActive, Attributes: map[string]string{
		"priority":              "10",
		AttributeMaxConcurrency: "1",
	}}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	if _, err := manager.Register(WithSkipPersist(t.Context()), auth); err != nil {
		t.Fatalf("Register(): %v", err)
	}
	if !globalAuthConcurrency.tryAcquire(auth.ID, 1) {
		t.Fatal("failed to acquire test slot")
	}
	t.Cleanup(func() { globalAuthConcurrency.release(auth.ID) })

	_, err := manager.SelectAuth(t.Context(), provider, model, cliproxyexecutor.Options{})
	var authErr *Error
	if !errors.As(err, &authErr) {
		t.Fatalf("SelectAuth() error = %v, want *auth.Error", err)
	}
	if authErr.Code != "credential_concurrency_exceeded" || !authErr.Retryable || authErr.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("busy error = %+v, want retryable 429 credential_concurrency_exceeded", authErr)
	}
	globalAuthConcurrency.release(auth.ID)
	if _, err := manager.SelectAuth(t.Context(), provider, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("SelectAuth() after release error = %v", err)
	}
}
