package executor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/mistralvibe"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	log "github.com/sirupsen/logrus"
)

// MistralVibeExecutor executes requests against Mistral's API using Mistral Vibe
// OIDC ID-token + tenant headers (or imported Mistral Vibe API keys).
type MistralVibeExecutor struct {
	cfg *config.Config
}

// NewMistralVibeExecutor creates a new Mistral Vibe executor bound to cfg.
func NewMistralVibeExecutor(cfg *config.Config) *MistralVibeExecutor {
	return &MistralVibeExecutor{cfg: cfg}
}

// Identifier returns the canonical provider identifier.
func (e *MistralVibeExecutor) Identifier() string { return constant.MistralVibe }

// UsesConfig reports whether the executor is bound to the provided config snapshot.
func (e *MistralVibeExecutor) UsesConfig(cfg *config.Config) bool {
	return e != nil && e.cfg == cfg
}

// SupportsApplyPatch reports that Mistral Vibe supports OpenAI apply_patch translation.
func (e *MistralVibeExecutor) SupportsApplyPatch() bool { return e != nil }

// PrepareRequest injects Mistral Vibe authentication and tenant headers into an HTTP request.
func (e *MistralVibeExecutor) PrepareRequest(req *http.Request, auth *cliproxyauth.Auth) error {
	if req == nil {
		return nil
	}
	creds := helps.ResolveMistralVibeCredentials(auth)
	applyMistralVibeHeaders(req, creds, false, nil)
	var attrs map[string]string
	if auth != nil {
		attrs = auth.Attributes
	}
	util.ApplyCustomHeadersFromAttrs(req, attrs)
	return nil
}

// HttpRequest prepares and executes an arbitrary HTTP request with Mistral Vibe credentials.
func (e *MistralVibeExecutor) HttpRequest(ctx context.Context, auth *cliproxyauth.Auth, req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("mistral-vibe executor: request is nil")
	}
	if ctx == nil {
		ctx = req.Context()
	}
	httpReq := req.WithContext(ctx)
	if err := e.PrepareRequest(httpReq, auth); err != nil {
		return nil, err
	}
	httpClient := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	return httpClient.Do(httpReq)
}

func (e *MistralVibeExecutor) resolveCredentialsWithTenant(ctx context.Context, auth *cliproxyauth.Auth) (helps.MistralVibeCredentials, error) {
	creds := helps.ResolveMistralVibeCredentials(auth)
	if strings.TrimSpace(creds.BearerToken) == "" {
		return creds, statusErr{code: http.StatusUnauthorized, msg: "missing mistral-vibe credential"}
	}
	if creds.AuthMode == mistralvibe.AuthModeOIDC && creds.OrganizationID == "" {
		client := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, mistralvibe.TokenTimeout)
		authSvc := mistralvibe.NewMistralVibeAuthWithConfig(e.cfg, client, mistralvibe.OIDCConfig{
			Issuer:     creds.Issuer,
			ClientID:   creds.ClientID,
			Audience:   creds.Audience,
			APIBaseURL: creds.BaseURL,
		})
		tenant, errTenant := authSvc.DiscoverWorkspace(ctx, creds.BearerToken, creds.WorkspaceID)
		if errTenant != nil {
			log.WithError(errTenant).Warn("mistral-vibe executor: lazy workspace discovery failed")
		} else if tenant != nil {
			creds.OrganizationID = tenant.OrganizationID
			creds.WorkspaceID = tenant.WorkspaceID
			if auth != nil {
				if auth.Metadata == nil {
					auth.Metadata = make(map[string]any)
				}
				if auth.Attributes == nil {
					auth.Attributes = make(map[string]string)
				}
				if tenant.OrganizationID != "" {
					auth.Metadata["organization_id"] = tenant.OrganizationID
					auth.Attributes["organization_id"] = tenant.OrganizationID
				}
				if tenant.WorkspaceID != "" {
					auth.Metadata["workspace_id"] = tenant.WorkspaceID
					auth.Attributes["workspace_id"] = tenant.WorkspaceID
				}
			}
		}
	}
	return creds, nil
}

// Execute performs a non-streaming chat completion request against Mistral Vibe.
func (e *MistralVibeExecutor) Execute(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (resp cliproxyexecutor.Response, err error) {
	if opts.SourceFormat == sdktranslator.FormatOpenAIDecisions {
		return resp, statusErr{code: http.StatusNotFound, msg: "Mistral Vibe does not support Decisions"}
	}
	ctx = helps.EnsureSessionContext(ctx, opts, req.Payload)
	baseModel := thinking.ParseSuffix(req.Model).ModelName
	reporter := helps.NewExecutorUsageReporter(ctx, e, baseModel, auth)
	defer reporter.TrackFailure(ctx, &err)

	creds, errCreds := e.resolveCredentialsWithTenant(ctx, auth)
	if errCreds != nil {
		err = errCreds
		return resp, err
	}

	from := opts.SourceFormat
	responseFormat := cliproxyexecutor.ResponseFormatOrSource(opts)
	to := sdktranslator.FromString("openai")

	originalPayloadSource := req.Payload
	if len(opts.OriginalRequest) > 0 {
		originalPayloadSource = opts.OriginalRequest
	}
	originalPayload := bytes.Clone(originalPayloadSource)
	originalTranslated := helps.TranslateRequestWithCodexMultiAgentV2(ctx, opts.Headers, e.cfg, from, to, baseModel, originalPayload, false)
	body, err := helps.TranslateRequestReturningError(ctx, opts.Headers, e.cfg, from, to, baseModel, bytes.Clone(req.Payload), false, false)
	if err != nil {
		return resp, err
	}

	upstreamModel := helps.NormalizeMistralVibeModel(baseModel)
	reporter.SetUpstreamModel(upstreamModel)
	doc := ojson.NewDoc(body)
	if err = doc.Set("model", upstreamModel); err != nil {
		return resp, fmt.Errorf("mistral-vibe executor: failed to set model: %w", err)
	}
	if err = helps.ApplyRequestThinkingDocContext(ctx, doc, req, opts, from.String(), to.String(), e.Identifier()); err != nil {
		return resp, err
	}
	helps.NormalizeMistralVibeRequestDoc(doc)

	requestedModel := helps.PayloadRequestedModel(opts, req.Model)
	requestPath := helps.PayloadRequestPath(opts)
	// Payload configuration is strictly the final semantic barrier before sending.
	helps.ApplyPayloadConfigWithRequestDoc(e.cfg, baseModel, to.String(), from.String(), "", doc, originalTranslated, requestedModel, requestPath, opts.Headers)
	body = doc.Bytes()
	reporter.SetTranslatedReasoningEffort(body, to.String())

	endpoint := helps.ResolveMistralVibeChatURL(creds.BaseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return resp, err
	}
	applyMistralVibeHeaders(httpReq, creds, false, opts.Headers)
	var attrs map[string]string
	if auth != nil {
		attrs = auth.Attributes
	}
	util.ApplyCustomHeadersFromAttrs(httpReq, attrs, opts.Headers)

	var authID, authLabel, authType, authValue string
	if auth != nil {
		authID = auth.ID
		authLabel = auth.Label
		authType, authValue = auth.AccountInfo()
	}
	helps.RecordAPIRequest(ctx, e.cfg, helps.UpstreamRequestLog{
		URL:       endpoint,
		Method:    http.MethodPost,
		Headers:   httpReq.Header.Clone(),
		Body:      body,
		Provider:  e.Identifier(),
		AuthID:    authID,
		AuthLabel: authLabel,
		AuthType:  authType,
		AuthValue: authValue,
	})

	httpClient := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	httpClient = reporter.TrackHTTPClient(httpClient)
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		helps.RecordAPIResponseError(ctx, e.cfg, err)
		return resp, err
	}
	defer func() {
		if errClose := httpResp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe executor: close response body error: %v", errClose)
		}
	}()

	helps.RecordAPIResponseMetadata(ctx, e.cfg, httpResp.StatusCode, httpResp.Header.Clone())
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		b, errRead := io.ReadAll(httpResp.Body)
		helps.AppendAPIResponseChunk(ctx, e.cfg, b)
		if errRead != nil {
			helps.RecordAPIResponseError(ctx, e.cfg, errRead)
		}
		helps.LogWithRequestID(ctx).Debugf("request error, error status: %d, error message: %s", httpResp.StatusCode, helps.SummarizeErrorBody(httpResp.Header.Get("Content-Type"), b))
		err = newOpenAICompatStatusError(httpResp.StatusCode, httpResp.Header, b)
		return resp, err
	}

	data, err := io.ReadAll(httpResp.Body)
	helps.AppendAPIResponseChunk(ctx, e.cfg, data)
	if err != nil {
		helps.RecordAPIResponseError(ctx, e.cfg, err)
		return resp, err
	}

	normalizedData := helps.NormalizeMistralVibeResponse(data)
	reporter.ObserveResponseModel(normalizedData)
	var param any
	out := sdktranslator.TranslateNonStream(ctx, to, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, normalizedData, &param)
	if helps.ApplyPatchTranslationError(param) != nil || len(out) == 0 {
		return cliproxyexecutor.Response{}, statusErr{code: http.StatusBadGateway, msg: helps.ApplyPatchUpstreamErrorMessage}
	}
	reporter.Publish(ctx, helps.ParseOpenAIUsage(normalizedData))
	if responseFormat == sdktranslator.FormatOpenAIResponse {
		out = helps.EnsureResponsesUsageDetails(out)
	}
	resp = cliproxyexecutor.Response{Payload: out, Headers: httpResp.Header.Clone()}
	return resp, nil
}

// ExecuteStream performs a streaming chat completion request against Mistral Vibe.
func (e *MistralVibeExecutor) ExecuteStream(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (_ *cliproxyexecutor.StreamResult, err error) {
	if opts.SourceFormat == sdktranslator.FormatOpenAIDecisions {
		return nil, statusErr{code: http.StatusNotFound, msg: "Mistral Vibe does not support Decisions"}
	}
	ctx = helps.EnsureSessionContext(ctx, opts, req.Payload)
	baseModel := thinking.ParseSuffix(req.Model).ModelName
	reporter := helps.NewExecutorUsageReporter(ctx, e, baseModel, auth)
	defer reporter.TrackFailure(ctx, &err)

	creds, errCreds := e.resolveCredentialsWithTenant(ctx, auth)
	if errCreds != nil {
		err = errCreds
		return nil, err
	}

	from := opts.SourceFormat
	responseFormat := cliproxyexecutor.ResponseFormatOrSource(opts)
	to := sdktranslator.FromString("openai")

	originalPayloadSource := req.Payload
	if len(opts.OriginalRequest) > 0 {
		originalPayloadSource = opts.OriginalRequest
	}
	originalPayload := bytes.Clone(originalPayloadSource)
	originalTranslated := helps.TranslateRequestWithCodexMultiAgentV2(ctx, opts.Headers, e.cfg, from, to, baseModel, originalPayload, true)
	body, err := helps.TranslateRequestReturningError(ctx, opts.Headers, e.cfg, from, to, baseModel, bytes.Clone(req.Payload), true, false)
	if err != nil {
		return nil, err
	}

	upstreamModel := helps.NormalizeMistralVibeModel(baseModel)
	reporter.SetUpstreamModel(upstreamModel)
	doc := ojson.NewDoc(body)
	if err = doc.Set("model", upstreamModel); err != nil {
		return nil, fmt.Errorf("mistral-vibe executor: failed to set model: %w", err)
	}
	if err = helps.ApplyRequestThinkingDocContext(ctx, doc, req, opts, from.String(), to.String(), e.Identifier()); err != nil {
		return nil, err
	}
	helps.NormalizeMistralVibeRequestDoc(doc)

	requestedModel := helps.PayloadRequestedModel(opts, req.Model)
	requestPath := helps.PayloadRequestPath(opts)
	// Payload configuration is strictly the final semantic barrier before sending.
	helps.ApplyPayloadConfigWithRequestDoc(e.cfg, baseModel, to.String(), from.String(), "", doc, originalTranslated, requestedModel, requestPath, opts.Headers)
	body = doc.Bytes()
	reporter.SetTranslatedReasoningEffort(body, to.String())

	endpoint := helps.ResolveMistralVibeChatURL(creds.BaseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	applyMistralVibeHeaders(httpReq, creds, true, opts.Headers)
	var attrs map[string]string
	if auth != nil {
		attrs = auth.Attributes
	}
	util.ApplyCustomHeadersFromAttrs(httpReq, attrs, opts.Headers)

	var authID, authLabel, authType, authValue string
	if auth != nil {
		authID = auth.ID
		authLabel = auth.Label
		authType, authValue = auth.AccountInfo()
	}
	helps.RecordAPIRequest(ctx, e.cfg, helps.UpstreamRequestLog{
		URL:       endpoint,
		Method:    http.MethodPost,
		Headers:   httpReq.Header.Clone(),
		Body:      body,
		Provider:  e.Identifier(),
		AuthID:    authID,
		AuthLabel: authLabel,
		AuthType:  authType,
		AuthValue: authValue,
	})

	httpClient := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	httpClient = reporter.TrackHTTPClient(httpClient)
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		helps.RecordAPIResponseError(ctx, e.cfg, err)
		return nil, err
	}
	helps.RecordAPIResponseMetadata(ctx, e.cfg, httpResp.StatusCode, httpResp.Header.Clone())
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		b, errRead := io.ReadAll(httpResp.Body)
		helps.AppendAPIResponseChunk(ctx, e.cfg, b)
		if errRead != nil {
			helps.RecordAPIResponseError(ctx, e.cfg, errRead)
		}
		helps.LogWithRequestID(ctx).Debugf("request error, error status: %d, error message: %s", httpResp.StatusCode, helps.SummarizeErrorBody(httpResp.Header.Get("Content-Type"), b))
		if errClose := httpResp.Body.Close(); errClose != nil {
			log.Errorf("mistral-vibe executor: close response body error: %v", errClose)
		}
		err = newOpenAICompatStatusError(httpResp.StatusCode, httpResp.Header, b)
		return nil, err
	}

	out := make(chan cliproxyexecutor.StreamChunk)
	go func() {
		defer close(out)
		defer func() {
			if errClose := httpResp.Body.Close(); errClose != nil {
				log.Errorf("mistral-vibe executor: close response body error: %v", errClose)
			}
		}()

		scanner := bufio.NewScanner(httpResp.Body)
		scanner.Buffer(nil, helps.StreamScannerBuffer)
		claudeInputTokens := helps.NewClaudeInputTokenState(from, to, responseFormat, originalPayload)
		var streamUsage helps.StreamUsageBuffer
		var terminalDelivered bool
		defer func() {
			if errCtx := ctx.Err(); errCtx != nil && !terminalDelivered {
				if !streamUsage.PublishFailure(ctx, reporter, errCtx) {
					reporter.PublishFailure(ctx, errCtx)
				}
				return
			}
			streamUsage.Publish(ctx, reporter)
		}()

		failStream := func(errStream error, containsPayload bool) {
			loggedErr := errStream
			if containsPayload {
				code := http.StatusBadGateway
				var sErr statusErr
				if errors.As(errStream, &sErr) && sErr.code > 0 {
					code = sErr.code
				}
				loggedErr = statusErr{code: code, msg: "upstream stream returned an error payload"}
			}
			helps.RecordAPIResponseError(ctx, e.cfg, loggedErr)
			if !streamUsage.PublishFailure(ctx, reporter, loggedErr) {
				reporter.PublishFailure(ctx, loggedErr)
			}
			select {
			case out <- cliproxyexecutor.StreamChunk{Err: errStream}:
			case <-ctx.Done():
			}
		}

		var param any
		helps.InitializeApplyPatchStream(ctx, to, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, &param)
		var sawDone bool
		var sawFinishReason bool
		var streamFailed bool
		var streamAborted bool
		var upstreamEvent string
		var frameData [][]byte

		processFrame := func() bool {
			eventName := upstreamEvent
			upstreamEvent = ""
			dataLines := frameData
			frameData = nil
			if len(dataLines) == 0 {
				if openAICompatErrorEvent(eventName) {
					failStream(statusErr{code: http.StatusBadGateway, msg: "upstream error event ended without data"}, false)
					streamFailed = true
					return true
				}
				return false
			}
			payload := bytes.TrimSpace(bytes.Join(dataLines, []byte("\n")))
			isDone := bytes.Equal(payload, []byte("[DONE]"))
			if isDone && openAICompatErrorEvent(eventName) {
				failStream(statusErr{code: http.StatusBadGateway, msg: "upstream error event ended before [DONE]"}, false)
				streamFailed = true
				return true
			}
			if !isDone {
				if streamErr, isErr := openAICompatStreamDataError(payload, eventName); isErr {
					failStream(streamErr, true)
					streamFailed = true
					return true
				}
				if openAICompatErrorEvent(eventName) {
					msg := strings.TrimSpace(string(payload))
					containsPayload := msg != ""
					if !containsPayload {
						msg = "upstream error event ended without data"
					}
					failStream(statusErr{code: http.StatusBadGateway, msg: msg}, containsPayload)
					streamFailed = true
					return true
				}
				payload = helps.NormalizeMistralVibeStreamChunk(payload)
				if !sawFinishReason && mistralVibeChunkHasFinishReason(payload) {
					sawFinishReason = true
				}
			}

			streamLine := append([]byte("data: "), payload...)
			reporter.ObserveResponseModel(streamLine)
			streamUsage.ObserveOpenAIStream(streamLine)
			chunks := helps.TranslateStreamWithClaudeInputTokens(ctx, to, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, streamLine, &param, claudeInputTokens)
			helps.RecordApplyPatchStreamFailure(ctx, param, reporter, statusErr{code: http.StatusBadGateway, msg: helps.ApplyPatchUpstreamErrorMessage})
			for i := range chunks {
				select {
				case out <- cliproxyexecutor.StreamChunk{Payload: chunks[i]}:
				case <-ctx.Done():
					streamAborted = true
					return true
				}
			}
			if helps.StopApplyPatchStream(ctx, param, reporter, out, statusErr{code: http.StatusBadGateway, msg: helps.ApplyPatchUpstreamErrorMessage}) {
				streamFailed = true
				return true
			}
			if isDone {
				sawDone = true
				terminalDelivered = true
				return true
			}
			return false
		}

	scanLoop:
		for scanner.Scan() {
			line := scanner.Bytes()
			helps.AppendAPIResponseChunk(ctx, e.cfg, line)
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				if processFrame() {
					break scanLoop
				}
				continue
			}
			if bytes.HasPrefix(trimmed, dataTag) {
				frameData = append(frameData, bytes.Clone(bytes.TrimSpace(trimmed[len(dataTag):])))
				continue
			}
			if bytes.HasPrefix(trimmed, []byte("event:")) {
				upstreamEvent = strings.TrimSpace(string(trimmed[len("event:"):]))
				continue
			}
			if bytes.HasPrefix(trimmed, []byte(":")) || bytes.HasPrefix(trimmed, []byte("id:")) || bytes.HasPrefix(trimmed, []byte("retry:")) {
				continue
			}
			if bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("[")) {
				if streamErr, isErr := openAICompatStreamDataError(trimmed, upstreamEvent); isErr {
					failStream(streamErr, true)
					streamFailed = true
					break scanLoop
				}
			}
		}

		errScan := scanner.Err()
		if errScan == nil && !sawDone && !streamFailed && !streamAborted && (len(frameData) > 0 || openAICompatErrorEvent(upstreamEvent)) {
			_ = processFrame()
		}
		if streamFailed || streamAborted {
			return
		}
		if helps.EndApplyPatchStream(ctx, param, reporter, out, statusErr{code: http.StatusBadGateway, msg: helps.ApplyPatchUpstreamErrorMessage}) {
			return
		}
		if errScan != nil {
			if terminalDelivered && errors.Is(errScan, context.Canceled) {
				return
			}
			failStream(errScan, false)
			return
		}
		if ctx.Err() != nil {
			return
		}
		if !sawDone && !sawFinishReason {
			failStream(statusErr{code: http.StatusBadGateway, msg: "upstream stream closed before [DONE]", cause: io.ErrUnexpectedEOF, streamTruncated: true}, false)
			return
		}
		if !sawDone {
			doneChunks := helps.TranslateStreamWithClaudeInputTokens(ctx, to, responseFormat, req.Model, helps.ApplyPatchOriginalRequest(req, opts), body, []byte("data: [DONE]"), &param, claudeInputTokens)
			for i := range doneChunks {
				select {
				case out <- cliproxyexecutor.StreamChunk{Payload: doneChunks[i]}:
				case <-ctx.Done():
					return
				}
			}
		}
		terminalDelivered = true
	}()

	return &cliproxyexecutor.StreamResult{Headers: httpResp.Header.Clone(), Chunks: out}, nil
}

// CountTokens estimates input tokens locally using the OpenAI chat tokenizer.
func (e *MistralVibeExecutor) CountTokens(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if opts.SourceFormat == sdktranslator.FormatOpenAIDecisions {
		return cliproxyexecutor.Response{}, statusErr{code: http.StatusBadRequest, msg: "Decisions does not support token counting"}
	}
	baseModel := thinking.ParseSuffix(req.Model).ModelName
	from := opts.SourceFormat
	responseFormat := cliproxyexecutor.ResponseFormatOrSource(opts)
	to := sdktranslator.FromString("openai")

	translated, updatesChanged, err := helps.TranslateRequestWithAPIKeyModelCompatibilityAndUpdateIntent(ctx, opts.Headers, e.cfg, from, to, baseModel, req.Payload, false, false)
	if err != nil {
		return cliproxyexecutor.Response{}, err
	}
	originalTranslated := append([]byte(nil), translated...)
	if len(opts.OriginalRequest) > 0 {
		originalTranslated, _, _ = helps.TranslateRequestWithAPIKeyModelCompatibilityAndUpdateIntent(ctx, opts.Headers, e.cfg, from, to, baseModel, opts.OriginalRequest, false, false)
	}

	doc := ojson.NewDoc(translated)
	if err = helps.ApplyRequestThinkingDocContext(ctx, doc, req, opts, from.String(), to.String(), e.Identifier(), updatesChanged); err != nil {
		return cliproxyexecutor.Response{}, err
	}
	helps.NormalizeMistralVibeRequestDoc(doc)
	ctxWithFinalizer := helps.WithPayloadFinalizer(ctx, helps.NewPayloadFinalizer(e.cfg, e.Identifier(), baseModel, to.String(), "", originalTranslated, req, opts))
	helps.FinalizePayloadDoc(ctxWithFinalizer, doc)
	translated = doc.Bytes()

	enc, err := helps.TokenizerForModel(baseModel)
	if err != nil {
		return cliproxyexecutor.Response{}, fmt.Errorf("mistral-vibe executor: tokenizer init failed: %w", err)
	}
	count, err := helps.CountOpenAIChatTokens(enc, translated)
	if err != nil {
		return cliproxyexecutor.Response{}, fmt.Errorf("mistral-vibe executor: token counting failed: %w", err)
	}
	usageJSON := helps.BuildOpenAIUsageJSON(count)
	translatedUsage := sdktranslator.TranslateTokenCount(ctx, to, responseFormat, count, usageJSON)
	return cliproxyexecutor.Response{Payload: translatedUsage}, nil
}

// Refresh rotates a Mistral Vibe OIDC refresh token to obtain a fresh ID token.
func (e *MistralVibeExecutor) Refresh(ctx context.Context, auth *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
	log.Debugf("mistral-vibe executor: refresh called")
	if refreshed, handled, err := helps.RefreshAuthViaHome(ctx, e.cfg, auth); handled {
		return refreshed, err
	}
	if auth == nil {
		return nil, fmt.Errorf("mistral-vibe executor: auth is nil")
	}
	client := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 30*time.Second)
	return sdkauth.RefreshMistralVibe(ctx, e.cfg, auth, client)
}

func applyMistralVibeHeaders(r *http.Request, creds helps.MistralVibeCredentials, stream bool, clientHeaders http.Header) {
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

func mistralVibeChunkHasFinishReason(payload []byte) bool {
	if len(payload) == 0 || !ojson.ValidBytes(payload) {
		return false
	}
	fr := ojson.GetBytesNoCopy(payload, "choices.0.finish_reason")
	return fr.Exists() && fr.Type == ojson.String && strings.TrimSpace(fr.String()) != ""
}
