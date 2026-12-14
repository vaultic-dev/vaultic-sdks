package vaultic_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vaultic "github.com/vaultic-dev/vaultic-sdks/go"
)

const base = "/workspaces/acme/projects/api/environments/prod"

type fake struct {
	mu            sync.Mutex
	values        map[string]string
	failExport    bool
	renews        int32
	renewFailures int32
}

func (f *fake) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "application/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.String() == base+"/export?include=versions":
		if f.failExport {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		etag := "v"
		for k, v := range f.values {
			etag += k + "=" + v + ";"
		}
		if r.Header.Get("if-none-match") == etag {
			w.WriteHeader(304)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"values": f.values, "versions": map[string]int{}, "secretIds": map[string]string{}, "etag": etag})
	case r.URL.Path == base+"/dynamic-secrets/DB/leases":
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"leaseId": "L1", "value": map[string]string{"username": "u"},
			"expiresAt":    time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339Nano),
			"maxExpiresAt": time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano),
		})
	case strings.HasSuffix(r.URL.Path, "/leases/L1/renew"):
		atomic.AddInt32(&f.renews, 1)
		if atomic.AddInt32(&f.renewFailures, -1) >= 0 {
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"error":"try later"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"expiresAt": time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339Nano)})
	case strings.HasSuffix(r.URL.Path, "/leases/L1"):
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}
}

func newClient(t *testing.T, f *fake, push bool) *vaultic.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	c, err := vaultic.New(vaultic.Options{
		ServerURL: srv.URL, Workspace: "acme", Project: "api", Environment: "prod",
		Auth: vaultic.ServiceToken("sht_x"), RefreshInterval: time.Second, Push: push,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func TestRefreshReportsFailureButGetKeepsServingTheCache(t *testing.T) {
	f := &fake{values: map[string]string{"A": "1"}}
	c := newClient(t, f, false)
	ctx := context.Background()
	if v, err := c.Get(ctx, "A"); err != nil || v != "1" {
		t.Fatalf("get: %q %v", v, err)
	}
	f.mu.Lock()
	f.failExport = true
	f.mu.Unlock()
	if _, err := c.Refresh(ctx); err == nil {
		t.Fatal("Refresh should report the failure")
	}
	if v, err := c.Get(ctx, "A"); err != nil || v != "1" {
		t.Fatalf("stale get: %q %v", v, err)
	}
}

func TestOnChangeIsNotFiredForTheFirstSnapshot(t *testing.T) {
	f := &fake{values: map[string]string{"A": "1"}}
	c := newClient(t, f, false)
	var fired int32
	c.OnChange(nil, func(string, *string, *string) { atomic.AddInt32(&fired, 1) })
	if _, err := c.Get(context.Background(), "A"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := atomic.LoadInt32(&fired); n != 0 {
		t.Fatalf("handler fired %d times for the first snapshot", n)
	}
	f.mu.Lock()
	f.values = map[string]string{"A": "2"}
	f.mu.Unlock()
	if changed, err := c.Refresh(context.Background()); err != nil || !changed {
		t.Fatalf("refresh: %v %v", changed, err)
	}
	if n := atomic.LoadInt32(&fired); n != 1 {
		t.Fatalf("handler fired %d times for one change", n)
	}
}

func TestLeaseKeepsRenewingAfterATransient503(t *testing.T) {
	f := &fake{values: map[string]string{"A": "1"}}
	atomic.StoreInt32(&f.renewFailures, 1)
	c := newClient(t, f, false)
	if _, err := c.Lease(context.Background(), "DB", vaultic.LeaseOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(7 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt32(&f.renews) < 3 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := atomic.LoadInt32(&f.renews); n < 2 {
		t.Fatalf("renewal stopped after the 503 (renew calls: %d)", n)
	}
}
