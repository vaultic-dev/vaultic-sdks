// Package vaultic is the official Vaultic runtime SDK for Go: fetch secrets by name, cache them
// in memory, refresh them live (rotation-aware), and authenticate keylessly via workload identity.
package vaultic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultServerURL is used when neither Options.ServerURL nor $VAULTIC_API_URL is set.
const DefaultServerURL = "https://vaultic.dev/api"

// Consumer identifies this app for rotation checkpoints.
type Consumer struct {
	Identifier string
	Kind       string // default "sdk-go"
}

// Options configures a Client. Empty fields fall back to $VAULTIC_API_URL, $VAULTIC_WORKSPACE,
// $VAULTIC_PROJECT, $VAULTIC_ENVIRONMENT and (for Auth) $VAULTIC_TOKEN.
type Options struct {
	ServerURL, Workspace, Project, Environment string
	Auth                                       AuthProvider
	RefreshInterval                            time.Duration // default 60s
	StaleIfError                               time.Duration // default 1h (0 = default); negative = no stale window beyond RefreshInterval
	Push                                       bool          // subscribe to the SSE change stream
	Consumer                                   *Consumer
	HTTPClient                                 *http.Client // TLS verification stays on unless you change it
	OnError                                    func(error)  // background failures; never receives secret values
}

type snapshot struct {
	values    map[string]string
	versions  map[string]int
	secretIDs map[string]string
	etag      string
	fetchedAt time.Time
}

type listener struct {
	keys map[string]bool // nil = all keys
	fn   func(key string, next, prev *string)
}

// Client is safe for concurrent use.
type Client struct {
	serverURL, workspace, project, environment string
	auth                                       AuthProvider
	http                                       *http.Client
	refresh, stale                             time.Duration
	push                                       bool
	consumer                                   *Consumer
	onError                                    func(error)

	bg     context.Context
	cancel context.CancelFunc

	mu        sync.Mutex // guards snap, listeners, failures, started, leases, closed
	snap      *snapshot
	listeners map[int]listener
	nextID    int
	failures  int
	started   bool
	closed    bool
	leases    map[*Lease]struct{}

	fetchMu sync.Mutex // serializes network refreshes
}

// New validates options and returns a Client. No network I/O happens until first use.
func New(o Options) (*Client, error) {
	pick := func(v, env string) string {
		if v != "" {
			return v
		}
		return os.Getenv(env)
	}
	c := &Client{
		serverURL:   strings.TrimRight(pick(o.ServerURL, "VAULTIC_API_URL"), "/"),
		workspace:   pick(o.Workspace, "VAULTIC_WORKSPACE"),
		project:     pick(o.Project, "VAULTIC_PROJECT"),
		environment: pick(o.Environment, "VAULTIC_ENVIRONMENT"),
		auth:        o.Auth,
		http:        o.HTTPClient,
		refresh:     o.RefreshInterval,
		stale:       o.StaleIfError,
		push:        o.Push,
		onError:     o.OnError,
		listeners:   map[int]listener{},
		leases:      map[*Lease]struct{}{},
	}
	if c.serverURL == "" {
		c.serverURL = DefaultServerURL
	}
	if c.workspace == "" || c.project == "" || c.environment == "" {
		return nil, errors.New("vaultic: workspace, project and environment are required (options or $VAULTIC_WORKSPACE / $VAULTIC_PROJECT / $VAULTIC_ENVIRONMENT)")
	}
	if c.auth == nil {
		if t := os.Getenv("VAULTIC_TOKEN"); t != "" {
			c.auth = ServiceToken(t)
		} else {
			return nil, fmt.Errorf("%w: no auth configured: set Options.Auth or $VAULTIC_TOKEN", ErrAuthentication)
		}
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: 15 * time.Second}
	}
	if c.refresh <= 0 {
		c.refresh = 60 * time.Second
	}
	if c.refresh < time.Second {
		c.refresh = time.Second
	}
	if c.stale < 0 {
		c.stale = 0
	} else if o.StaleIfError == 0 {
		c.stale = time.Hour
	}
	if o.Consumer != nil {
		cc := *o.Consumer
		if cc.Kind == "" {
			cc.Kind = "sdk-go"
		}
		c.consumer = &cc
	}
	c.bg, c.cancel = context.WithCancel(context.Background())
	return c, nil
}

// Get returns the value for key (loading on first use). It returns an error wrapping
// ErrNotFound if the key is unset.
func (c *Client) Get(ctx context.Context, key string) (string, error) {
	v, ok, err := c.TryGet(ctx, key)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", &Error{Status: 404, Message: fmt.Sprintf("Secret %q is not set in this environment", key), kind: ErrNotFound}
	}
	return v, nil
}

// TryGet is like Get but reports unset keys via ok=false instead of an error.
func (c *Client) TryGet(ctx context.Context, key string) (string, bool, error) {
	s, err := c.ensure(ctx)
	if err != nil {
		return "", false, err
	}
	v, ok := s.values[key]
	return v, ok, nil
}

// GetAll returns a copy of the full resolved key→value map.
func (c *Client) GetAll(ctx context.Context) (map[string]string, error) {
	s, err := c.ensure(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(s.values))
	for k, v := range s.values {
		out[k] = v
	}
	return out, nil
}

// Refresh re-checks the server now and reports whether the values changed.
func (c *Client) Refresh(ctx context.Context) (bool, error) {
	c.mu.Lock()
	before := ""
	if c.snap != nil {
		before = c.snap.etag
	}
	c.mu.Unlock()
	if err := c.refreshOnce(ctx, true); err != nil { // an explicit refresh reports failure instead of serving stale
		return false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	after := ""
	if c.snap != nil {
		after = c.snap.etag
	}
	return after != before, nil
}

// OnChange calls fn when any of keys (all keys if empty) changes, appears or is removed. A nil
// pointer means the key is absent on that side. It starts loading in the background and returns
// an unsubscribe function.
func (c *Client) OnChange(keys []string, fn func(key string, next, prev *string)) (unsubscribe func()) {
	l := listener{fn: fn}
	if len(keys) > 0 {
		l.keys = map[string]bool{}
		for _, k := range keys {
			l.keys[k] = true
		}
	}
	c.mu.Lock()
	id := c.nextID
	c.nextID++
	c.listeners[id] = l
	c.mu.Unlock()
	go func() {
		if _, err := c.ensure(c.bg); err != nil {
			c.report(err)
		}
	}()
	return func() {
		c.mu.Lock()
		delete(c.listeners, id)
		c.mu.Unlock()
	}
}

// GetPrevious returns the grace-window (pre-rotation) value. The error wraps ErrGone once the
// window has expired.
func (c *Client) GetPrevious(ctx context.Context, key string) (string, error) {
	res, err := c.do(ctx, http.MethodPost, "/secrets/"+url.PathEscape(key)+"/reveal?previous=true", nil, nil)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var b struct {
		Value *string `json:"value"`
	}
	if err := json.NewDecoder(res.Body).Decode(&b); err != nil || b.Value == nil {
		return "", errors.New("vaultic: server returned no previous value")
	}
	return *b.Value, nil
}

// Close stops background work, revokes any leases still held, and drops cached values.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	leases := make([]*Lease, 0, len(c.leases))
	for l := range c.leases {
		leases = append(leases, l)
	}
	c.mu.Unlock()
	var firstErr error
	for _, l := range leases {
		if err := l.Revoke(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	c.mu.Lock()
	c.closed = true
	c.snap = nil
	c.listeners = map[int]listener{}
	c.mu.Unlock()
	c.cancel()
	return firstErr
}

// ---------- internals ----------

func (c *Client) report(err error) {
	if c.onError != nil && err != nil && !errors.Is(err, context.Canceled) {
		c.onError(err)
	}
}

func (c *Client) envPath(suffix string) string {
	return "/workspaces/" + url.PathEscape(c.workspace) + "/projects/" + url.PathEscape(c.project) +
		"/environments/" + url.PathEscape(c.environment) + suffix
}

func (c *Client) do(ctx context.Context, method, suffix string, headers map[string]string, body any) (*http.Response, error) {
	ac := AuthContext{ServerURL: c.serverURL, Workspace: c.workspace, HTTP: c.http}
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	send := func(force bool) (*http.Response, error) {
		tok, err := c.auth.Token(ctx, ac, force)
		if err != nil {
			return nil, err
		}
		var rd *bytes.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.serverURL+c.envPath(suffix), rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("authorization", "Bearer "+tok)
		req.Header.Set("x-vaultic-source", "sdk-go")
		if payload != nil {
			req.Header.Set("content-type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%w: could not reach the Vaultic server at %s: %v", ErrNetwork, c.serverURL, err)
		}
		return res, nil
	}
	res, err := send(false)
	if err != nil {
		return nil, err
	}
	if res.StatusCode == http.StatusUnauthorized { // clock drift vs. our expiry arithmetic: re-exchange once
		res.Body.Close()
		if res, err = send(true); err != nil {
			return nil, err
		}
	}
	if res.StatusCode == http.StatusNotModified || (res.StatusCode >= 200 && res.StatusCode < 300) {
		return res, nil
	}
	defer res.Body.Close()
	var parsed map[string]any
	_ = json.NewDecoder(res.Body).Decode(&parsed)
	return nil, errorFromResponse(res.StatusCode, parsed)
}

// fetch returns (nil, nil) on 304.
func (c *Client) fetch(ctx context.Context, prev *snapshot) (*snapshot, error) {
	var h map[string]string
	if prev != nil {
		h = map[string]string{"if-none-match": prev.etag}
	}
	res, err := c.do(ctx, http.MethodGet, "/export?include=versions", h, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	var b struct {
		Values    map[string]string `json:"values"`
		Versions  map[string]int    `json:"versions"`
		SecretIDs map[string]string `json:"secretIds"`
		Etag      string            `json:"etag"`
	}
	if err := json.NewDecoder(res.Body).Decode(&b); err != nil {
		return nil, fmt.Errorf("vaultic: decoding export: %w", err)
	}
	if b.Values == nil {
		b.Values = map[string]string{}
	}
	return &snapshot{values: b.Values, versions: b.Versions, secretIDs: b.SecretIDs, etag: b.Etag, fetchedAt: time.Now()}, nil
}

func (c *Client) withinAllowance(s *snapshot) bool {
	return time.Since(s.fetchedAt) <= c.refresh+c.stale
}

func (c *Client) ensure(ctx context.Context) (*snapshot, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	s := c.snap
	c.mu.Unlock()
	if s != nil && c.withinAllowance(s) {
		return s, nil
	}
	if err := c.refreshOnce(ctx, false); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snap == nil {
		return nil, ErrClosed
	}
	return c.snap, nil
}

// refreshOnce performs one serialised network refresh. strict: a failure is returned even when
// stale values could still be served (used by the public Refresh).
func (c *Client) refreshOnce(ctx context.Context, strict bool) error {
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	prev := c.snap
	c.mu.Unlock()

	next, err := c.fetch(ctx, prev)
	if err != nil {
		c.mu.Lock()
		c.failures++
		serveStale := !strict && prev != nil && c.withinAllowance(prev)
		c.mu.Unlock()
		if serveStale {
			c.report(err)
			return nil
		}
		return err
	}

	c.mu.Lock()
	c.failures = 0
	if next == nil { // 304
		if c.snap != nil {
			c.snap.fetchedAt = time.Now()
		}
		c.mu.Unlock()
		return nil
	}
	c.snap = next
	first := !c.started
	if first {
		c.started = true
	}
	ls := make([]listener, 0, len(c.listeners))
	for _, l := range c.listeners {
		ls = append(ls, l)
	}
	c.mu.Unlock()

	if prev != nil { // the first snapshot is not a change: listeners hear about later differences only
		notify(prev, next, ls)
	}
	c.checkpoint(next)
	if first {
		go c.pollLoop()
		if c.push {
			go c.pushLoop()
		}
	}
	return nil
}

func notify(prev, next *snapshot, ls []listener) {
	before := prev.values
	keySet := map[string]bool{}
	for k := range before {
		keySet[k] = true
	}
	for k := range next.values {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, aok := before[k]
		b, bok := next.values[k]
		if aok == bok && a == b {
			continue
		}
		var nextP, prevP *string
		if bok {
			nextP = &b
		}
		if aok {
			prevP = &a
		}
		for _, l := range ls {
			if l.keys == nil || l.keys[k] {
				l.fn(k, nextP, prevP)
			}
		}
	}
}

func (c *Client) checkpoint(s *snapshot) {
	if c.consumer == nil {
		return
	}
	type entry struct {
		SecretID string `json:"secretId"`
		Version  int    `json:"version"`
	}
	secrets := make([]entry, 0, len(s.secretIDs))
	for k, id := range s.secretIDs {
		secrets = append(secrets, entry{id, s.versions[k]})
	}
	body := map[string]any{
		"identifier":             c.consumer.Identifier,
		"kind":                   c.consumer.Kind,
		"refreshIntervalSeconds": int(c.refresh.Round(time.Second) / time.Second),
		"secrets":                secrets,
	}
	go func() { // telemetry only: never fail the app
		ctx, cancel := context.WithTimeout(c.bg, 15*time.Second)
		defer cancel()
		res, err := c.do(ctx, http.MethodPost, "/consumers/checkpoint", nil, body)
		if err != nil {
			c.report(err)
			return
		}
		res.Body.Close()
	}()
}

func (c *Client) pollLoop() {
	for {
		c.mu.Lock()
		failures := c.failures
		c.mu.Unlock()
		backoff := 1.0
		if failures > 0 {
			backoff = float64(int(1) << min(failures, 5))
		}
		jitter := 1 + (rand.Float64()*0.2 - 0.1)
		select {
		case <-c.bg.Done():
			return
		case <-time.After(time.Duration(float64(c.refresh) * backoff * jitter)):
		}
		if err := c.refreshOnce(c.bg, false); err != nil {
			c.report(err)
		}
	}
}
