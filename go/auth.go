package vaultic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	k8sTokenPath    = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultAudience = "vaultic"
)

// AuthContext is what an AuthProvider needs to mint a token.
type AuthContext struct {
	ServerURL string
	Workspace string
	HTTP      *http.Client
}

// AuthProvider supplies a bearer token. force=true means the server rejected the last one.
type AuthProvider interface {
	Token(ctx context.Context, ac AuthContext, force bool) (string, error)
}

type staticToken string

func (t staticToken) Token(context.Context, AuthContext, bool) (string, error) { return string(t), nil }
func (staticToken) String() string                                             { return "ServiceToken(<redacted>)" }

// ServiceToken authenticates with a static sht_ token. Prefer WorkloadIdentity where available.
func ServiceToken(token string) AuthProvider { return staticToken(token) }

// WorkloadIdentityOptions configures keyless auth.
type WorkloadIdentityOptions struct {
	Provider string // name of the provider configured in the Vaultic workspace
	Audience string // default "vaultic"
	// OIDCToken overrides ambient discovery (tests, exotic runtimes).
	OIDCToken func(ctx context.Context, audience string) (string, error)
}

type workload struct {
	opts      WorkloadIdentityOptions
	mu        sync.Mutex
	token     string
	refreshAt time.Time
}

// WorkloadIdentity exchanges the runtime's OIDC token at POST /auth/workload, keeps the
// short-lived result in memory, and re-exchanges at expiry - max(60s, 20% of TTL).
func WorkloadIdentity(opts WorkloadIdentityOptions) AuthProvider {
	if opts.Audience == "" {
		opts.Audience = defaultAudience
	}
	return &workload{opts: opts}
}

func refreshAt(issued, expires time.Time) time.Time {
	ttl := expires.Sub(issued)
	margin := time.Duration(float64(ttl) * 0.2)
	if margin < 60*time.Second {
		margin = 60 * time.Second
	}
	return expires.Add(-margin)
}

func readTokenFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%w: reading OIDC token %s: %v", ErrAuthentication, path, err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("%w: OIDC token file %s is empty", ErrAuthentication, path)
	}
	return t, nil
}

func (w *workload) oidc(ctx context.Context, ac AuthContext) (string, error) {
	if w.opts.OIDCToken != nil {
		return w.opts.OIDCToken(ctx, w.opts.Audience)
	}
	if t := os.Getenv("VAULTIC_WORKLOAD_TOKEN"); t != "" {
		return t, nil
	}
	if p := os.Getenv("VAULTIC_WORKLOAD_TOKEN_FILE"); p != "" {
		return readTokenFile(p)
	}
	reqURL, reqTok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL != "" && reqTok != "" {
		u, err := url.Parse(reqURL)
		if err != nil {
			return "", fmt.Errorf("%w: bad ACTIONS_ID_TOKEN_REQUEST_URL", ErrAuthentication)
		}
		q := u.Query()
		q.Set("audience", w.opts.Audience)
		u.RawQuery = q.Encode()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header.Set("authorization", "Bearer "+reqTok)
		req.Header.Set("accept", "application/json")
		res, err := ac.HTTP.Do(req)
		if err != nil {
			return "", fmt.Errorf("%w: GitHub Actions OIDC endpoint: %v", ErrNetwork, err)
		}
		defer res.Body.Close()
		if res.StatusCode >= 400 {
			return "", fmt.Errorf("%w: GitHub Actions OIDC request failed with HTTP %d; the job needs `permissions: { id-token: write }`", ErrAuthentication, res.StatusCode)
		}
		var body struct {
			Value string `json:"value"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil || body.Value == "" {
			return "", fmt.Errorf("%w: GitHub Actions OIDC response had no value", ErrAuthentication)
		}
		return body.Value, nil
	}
	if _, err := os.Stat(k8sTokenPath); err == nil {
		return readTokenFile(k8sTokenPath)
	}
	for _, name := range []string{"VAULTIC_ID_TOKEN", "CI_JOB_JWT_V2"} {
		if t := os.Getenv(name); t != "" {
			return t, nil
		}
	}
	return "", fmt.Errorf("%w: no ambient OIDC token found (looked for $VAULTIC_WORKLOAD_TOKEN[_FILE], GitHub Actions, Kubernetes, GitLab CI)", ErrAuthentication)
}

func (w *workload) Token(ctx context.Context, ac AuthContext, force bool) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !force && w.token != "" && time.Now().Before(w.refreshAt) {
		return w.token, nil
	}
	oidc, err := w.oidc(ctx, ac)
	if err != nil {
		return "", err
	}
	issued := time.Now()
	payload, _ := json.Marshal(map[string]string{"workspace": ac.Workspace, "provider": w.opts.Provider, "token": oidc})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ac.ServerURL+"/auth/workload", bytes.NewReader(payload))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("x-vaultic-source", "sdk-go")
	res, err := ac.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNetwork, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var data map[string]any
	_ = json.Unmarshal(raw, &data)
	if res.StatusCode >= 400 {
		e := errorFromResponse(res.StatusCode, data)
		if res.StatusCode != 401 {
			e.kind = ErrAuthentication // a failed exchange is an authentication problem whatever the status
		}
		return "", e
	}
	tok, _ := data["token"].(string)
	exp, _ := data["expiresAt"].(string)
	expires, perr := time.Parse(time.RFC3339, exp)
	if tok == "" || perr != nil {
		return "", fmt.Errorf("%w: workload exchange returned no usable token", ErrAuthentication)
	}
	w.token, w.refreshAt = tok, refreshAt(issued, expires)
	return tok, nil
}
