/*
Copyright 2026 Byeonghoon Yoo.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package cloudflare provides rate-limited, typed adapters around cloudflare-go.
//
// HMAC ownership markers (ownership.go) take the signing key as a parameter.
// Provisioning and storing that key — a controller-owned Secret — is deferred
// to a later wave; until then callers pass nil and markers fall back to the
// legacy plaintext form.
package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"

	"github.com/isac322/flareway/internal/observability"
)

const (
	// DefaultRequestsPerSecond is part of the Flareway API.
	DefaultRequestsPerSecond = 3.5
	// DefaultRequestBurst is part of the Flareway API.
	DefaultRequestBurst = 10
	// GatewayListRequestsPerSecond is part of the Flareway API.
	GatewayListRequestsPerSecond = 8
	// GatewayListRequestBurst is part of the Flareway API.
	GatewayListRequestBurst = 20
	// DefaultMaxRetries is part of the Flareway API.
	DefaultMaxRetries = 3
	// DefaultHTTPTimeout bounds end-to-end Cloudflare HTTP calls (including body reads).
	DefaultHTTPTimeout = 60 * time.Second
	// DefaultTLSHandshakeTimeout bounds TLS handshakes against Cloudflare APIs.
	DefaultTLSHandshakeTimeout = 10 * time.Second
	// DefaultResponseHeaderTimeout bounds waiting for response headers.
	DefaultResponseHeaderTimeout = 30 * time.Second
	// DefaultIdleConnTimeout bounds idle keep-alive connections in the Cloudflare pool.
	DefaultIdleConnTimeout = 90 * time.Second
	// DefaultMaxRetryAfter caps server-supplied Retry-After / Retry-After-Ms backoff.
	DefaultMaxRetryAfter = 30 * time.Second
)

// API is the complete Cloudflare surface used by reconcilers.
type API interface {
	AccountAPI
	TunnelAPI
	TunnelAdministrationAPI
	DNSAPI
	WARPConnectorAPI
	AccessAPI
	NetworkAPI
	DeviceAPI
	OrganizationAPI
	GatewayAPI
}

// ClientFactory creates account-scoped clients without retaining API tokens.
type ClientFactory interface {
	Client(token, accountID string) API
}

// AccountClientFactory is the narrow factory surface used by the account reconciler.
type AccountClientFactory interface {
	AccountClient(token, accountID string) AccountAPI
}

// ClientOption configures the production Cloudflare client adapter.
type ClientOption func(*clientOptions)

type clientOptions struct {
	requestOptions []option.RequestOption
	limiter        *rate.Limiter
	locks          *tunnelLockSet
	listLimiter    *rate.Limiter
}

// WithBaseURL points the SDK at a trusted alternate API endpoint, primarily cfstub.
func WithBaseURL(baseURL string) ClientOption {
	return func(options *clientOptions) {
		options.requestOptions = append(options.requestOptions, option.WithBaseURL(baseURL))
	}
}

// WithRequestOptions appends low-level cloudflare-go request options.
func WithRequestOptions(requestOptions ...option.RequestOption) ClientOption {
	return func(options *clientOptions) {
		options.requestOptions = append(options.requestOptions, requestOptions...)
	}
}

// WithLimiter supplies a limiter, primarily for deterministic unit tests.
// Passed to NewFactory, it replaces the per-account limiter for every client.
func WithLimiter(limiter *rate.Limiter) ClientOption {
	return func(options *clientOptions) {
		options.limiter = limiter
	}
}

// WithListLimiter supplies the dedicated Gateway Lists limiter. Passed to
// NewFactory, it replaces the per-account list limiter for every client.
func WithListLimiter(limiter *rate.Limiter) ClientOption {
	return func(options *clientOptions) {
		options.listLimiter = limiter
	}
}

// Client is an account-scoped, rate-limited Cloudflare API adapter.
type Client struct {
	sdk         *cloudflaresdk.Client
	accountID   string
	tokenKind   tokenKind
	limiter     *rate.Limiter
	locks       *tunnelLockSet
	listLimiter *rate.Limiter
	logger      logr.Logger
}

// DefaultFactory shares rate limiters and tunnel locks across clients for an account.
type DefaultFactory struct {
	logger logr.Logger
	opts   []ClientOption

	mu           sync.Mutex
	limiters     map[string]*rate.Limiter
	listLimiters map[string]*rate.Limiter
	locks        *tunnelLockSet
}

// NewFactory returns the production client factory.
func NewFactory(logger logr.Logger, opts ...ClientOption) *DefaultFactory {
	return &DefaultFactory{
		logger:       logger,
		opts:         append([]ClientOption(nil), opts...),
		limiters:     make(map[string]*rate.Limiter),
		listLimiters: make(map[string]*rate.Limiter),
		locks:        newTunnelLockSet(),
	}
}

// AccountClient creates the read-only account verification surface.
func (factory *DefaultFactory) AccountClient(token, accountID string) AccountAPI {
	return factory.Client(token, accountID)
}

// Client creates an SDK adapter using the supplied token while reusing the account limiter.
func (factory *DefaultFactory) Client(token, accountID string) API {
	return factory.client(token, accountID)
}

// SweepClient creates an SDK adapter for the drift sweep. Every request is
// paced by the supplied sweep limiter instead of the account's reconciler
// limiter, so the sweep runs on its own budget, and automatic SDK retries are
// disabled so periodic fail-closed reads do not amplify 429/5xx load. The
// per-account Gateway Lists limiter and tunnel locks stay shared with reconciler clients.
func (factory *DefaultFactory) SweepClient(token, accountID string, limiter *rate.Limiter) API {
	return factory.client(token, accountID, WithLimiter(limiter), func(options *clientOptions) {
		options.requestOptions = append(options.requestOptions, option.WithMaxRetries(0))
	})
}

// client builds an account-scoped adapter. Overrides apply after the factory
// options so a caller-supplied limiter wins over the factory defaults.
func (factory *DefaultFactory) client(token, accountID string, overrides ...ClientOption) *Client {
	factory.mu.Lock()
	limiter := factory.limiters[accountID]
	if limiter == nil {
		limiter = rate.NewLimiter(rate.Limit(DefaultRequestsPerSecond), DefaultRequestBurst)
		factory.limiters[accountID] = limiter
	}
	listLimiter := factory.listLimiters[accountID]
	if listLimiter == nil {
		listLimiter = rate.NewLimiter(rate.Limit(GatewayListRequestsPerSecond), GatewayListRequestBurst)
		factory.listLimiters[accountID] = listLimiter
	}
	factory.mu.Unlock()

	// Factory options come last so an explicit WithLimiter or WithListLimiter
	// overrides the per-account defaults instead of being silently dropped.
	opts := []ClientOption{WithLimiter(limiter), WithListLimiter(listLimiter), func(options *clientOptions) { options.locks = factory.locks }}
	opts = append(opts, factory.opts...)
	opts = append(opts, overrides...)
	return New(token, accountID, factory.logger, opts...)
}

// New constructs an account-scoped Cloudflare client. Outside the SDK, only the
// token's kind is retained.
func New(token, accountID string, logger logr.Logger, opts ...ClientOption) *Client {
	options := clientOptions{
		limiter:     rate.NewLimiter(rate.Limit(DefaultRequestsPerSecond), DefaultRequestBurst),
		listLimiter: rate.NewLimiter(rate.Limit(GatewayListRequestsPerSecond), GatewayListRequestBurst),
		locks:       newTunnelLockSet(),
	}
	for _, apply := range opts {
		apply(&options)
	}

	requestOptions := []option.RequestOption{
		option.WithHTTPClient(newDefaultHTTPClient()),
		option.WithAPIToken(token),
		option.WithMaxRetries(DefaultMaxRetries),
		option.WithMiddleware(rateLimitMiddleware(options.limiter), loggingMiddleware(logger)),
	}
	requestOptions = append(requestOptions, options.requestOptions...)

	return &Client{
		sdk:         cloudflaresdk.NewClient(requestOptions...),
		accountID:   accountID,
		tokenKind:   tokenKindFor(token),
		limiter:     options.limiter,
		listLimiter: options.listLimiter,
		locks:       options.locks,
		logger:      logger,
	}
}

// TransientTransportError wraps mid-stream HTTP/2 resets or body-read EOF/network errors.
type TransientTransportError struct {
	Err error
}

func (e *TransientTransportError) Error() string {
	if e == nil || e.Err == nil {
		return "transient Cloudflare transport error"
	}
	return fmt.Sprintf("transient Cloudflare transport error: %v", e.Err)
}

func (e *TransientTransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func newDefaultHTTPClient() *http.Client {
	transport := cloneDefaultTransport()
	return &http.Client{
		Timeout:   DefaultHTTPTimeout,
		Transport: &hardenedTransport{base: transport, now: time.Now},
	}
}

func cloneDefaultTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		cloned := base.Clone()
		cloned.DialContext = (&net.Dialer{Timeout: DefaultResponseHeaderTimeout, KeepAlive: 30 * time.Second}).DialContext
		cloned.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
		cloned.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
		cloned.IdleConnTimeout = DefaultIdleConnTimeout
		return cloned
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: DefaultResponseHeaderTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   DefaultTLSHandshakeTimeout,
		ResponseHeaderTimeout: DefaultResponseHeaderTimeout,
		IdleConnTimeout:       DefaultIdleConnTimeout,
	}
}

type hardenedTransport struct {
	base http.RoundTripper
	now  func() time.Time
}

func (t *hardenedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, nil
	}
	t.capRetryAfter(resp)
	if resp.Body != nil {
		resp.Body = &transientReadCloser{rc: resp.Body}
	}
	return resp, nil
}

func (t *hardenedTransport) capRetryAfter(resp *http.Response) {
	capHeader := func(key string) {
		raw := resp.Header.Get(key)
		if raw == "" {
			return
		}
		if resp.Header == nil {
			return
		}
		switch key {
		case "Retry-After-Ms":
			if ms, err := strconv.ParseInt(raw, 10, 64); err == nil {
				maxMs := DefaultMaxRetryAfter.Milliseconds()
				if ms > maxMs {
					resp.Header = resp.Header.Clone()
					resp.Header.Set(key, strconv.FormatInt(maxMs, 10))
				}
			}
		case "Retry-After":
			if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
				maxSecs := int64(DefaultMaxRetryAfter.Seconds())
				if secs > maxSecs {
					resp.Header = resp.Header.Clone()
					resp.Header.Set(key, strconv.FormatInt(maxSecs, 10))
				}
				return
			}
			nowFn := t.now
			if nowFn == nil {
				nowFn = time.Now
			}
			if when, err := time.Parse(time.RFC1123, raw); err == nil {
				now := nowFn().UTC()
				if when.Sub(now) > DefaultMaxRetryAfter {
					resp.Header = resp.Header.Clone()
					resp.Header.Set(key, now.Add(DefaultMaxRetryAfter).Format(http.TimeFormat))
				}
			}
		}
	}
	capHeader("Retry-After-Ms")
	capHeader("Retry-After")
}

type transientReadCloser struct {
	rc io.ReadCloser
}

func (r *transientReadCloser) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		var already *TransientTransportError
		if !errors.As(err, &already) {
			return n, &TransientTransportError{Err: err}
		}
	}
	return n, err
}

func (r *transientReadCloser) Close() error {
	return r.rc.Close()
}

// ErrRateLimitWait marks a failure of the client-side rate limiter's Wait
// before a request was ever sent: the reservation could not be satisfied
// within the request context. The wrapped error keeps the original cause
// (for example x/time/rate's bare "would exceed context deadline" error,
// which matches neither context.Canceled nor context.DeadlineExceeded), so
// callers must detect this pacing origin with errors.Is rather than by
// message matching or by the absence of an HTTP status.
var ErrRateLimitWait = errors.New("wait for Cloudflare API rate limit")

func rateLimitMiddleware(limiter *rate.Limiter) option.Middleware {
	return func(request *http.Request, next option.MiddlewareNext) (*http.Response, error) {
		if err := limiter.Wait(request.Context()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRateLimitWait, err)
		}
		return next(request)
	}
}

func loggingMiddleware(logger logr.Logger) option.Middleware {
	return func(request *http.Request, next option.MiddlewareNext) (*http.Response, error) {
		response, err := next(request)
		observability.Default.ObserveCloudflareRequest(request.URL.Path, response)
		values := []any{"method", request.Method, "path", request.URL.Path}
		if response != nil {
			values = append(values, "status", response.StatusCode, "cfRay", response.Header.Get("cf-ray"))
		}
		if err != nil {
			// Deliberately omit err.Error(): SDK errors may contain response bodies.
			values = append(values, "errorType", fmt.Sprintf("%T", err))
			logger.Info("Cloudflare API request failed", values...)
			return response, err
		}
		logger.V(1).Info("Cloudflare API request completed", values...)
		return response, nil
	}
}

// WithTunnelLock serializes a read/compare/write sequence for one remote tunnel.
func (client *Client) WithTunnelLock(ctx context.Context, tunnelID string, fn func() error) error {
	release, err := client.locks.acquire(ctx, tunnelID)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

type tunnelLock struct {
	semaphore chan struct{}
	refs      int
}

type tunnelLockSet struct {
	mu    sync.Mutex
	locks map[string]*tunnelLock
}

func newTunnelLockSet() *tunnelLockSet {
	return &tunnelLockSet{locks: make(map[string]*tunnelLock)}
}

func (set *tunnelLockSet) acquire(ctx context.Context, key string) (func(), error) {
	set.mu.Lock()
	lock := set.locks[key]
	if lock == nil {
		lock = &tunnelLock{semaphore: make(chan struct{}, 1)}
		lock.semaphore <- struct{}{}
		set.locks[key] = lock
	}
	lock.refs++
	set.mu.Unlock()

	select {
	case <-ctx.Done():
		set.releaseReference(key, lock)
		return nil, fmt.Errorf("wait for Cloudflare tunnel %q lock: %w", key, ctx.Err())
	case <-lock.semaphore:
		return func() {
			lock.semaphore <- struct{}{}
			set.releaseReference(key, lock)
		}, nil
	}
}

func (set *tunnelLockSet) releaseReference(key string, lock *tunnelLock) {
	set.mu.Lock()
	defer set.mu.Unlock()
	lock.refs--
	if lock.refs == 0 {
		delete(set.locks, key)
	}
}
