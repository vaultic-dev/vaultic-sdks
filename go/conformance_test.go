package vaultic_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	vaultic "github.com/vaultic-dev/vaultic-sdks/go"
)

type spec struct {
	Client struct {
		Workspace, Project, Environment, Token string
		RefreshIntervalSeconds                 int
		StaleIfErrorSeconds                    int
	}
	Scenarios []scenario
}

type scenario struct {
	Name     string
	Push     bool
	Consumer *struct{ Identifier, Kind string }
	Steps    []map[string]any
}

func confDir() string {
	if d := os.Getenv("VAULTIC_CONFORMANCE_DIR"); d != "" {
		return d
	}
	abs, _ := filepath.Abs("../conformance")
	return abs
}

func startMock(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("node", filepath.Join(confDir(), "mock-server.mjs"))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("node not available: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	line, _ := bufio.NewReader(out).ReadString('\n')
	if !strings.HasPrefix(line, "LISTENING ") {
		t.Fatalf("mock server said %q", line)
	}
	return "http://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "LISTENING "))
}

// subset: arrays/objects in want must be matched by the same positions/keys in actual.
func subset(actual, want any) bool {
	switch w := want.(type) {
	case []any:
		a, ok := actual.([]any)
		if !ok || len(a) < len(w) {
			return false
		}
		for i := range w {
			if !subset(a[i], w[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		a, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range w {
			if !subset(a[k], v) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(actual, want) || fmt.Sprint(actual) == fmt.Sprint(want)
	}
}

func TestConformance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(confDir(), "scenarios.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sp spec
	if err := json.Unmarshal(raw, &sp); err != nil {
		t.Fatal(err)
	}
	base := startMock(t)

	post := func(path string, body any) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		res, err := http.Post(base+path, "application/json", rd)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	stats := func() map[string]any {
		res, err := http.Get(base + "/__control/stats")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(res.Body).Decode(&m)
		return m
	}
	waitFor := func(pred func() bool) bool {
		end := time.Now().Add(5 * time.Second)
		for time.Now().Before(end) {
			if pred() {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return pred()
	}
	sentinels := map[string]error{"NotFound": vaultic.ErrNotFound, "Gone": vaultic.ErrGone, "Forbidden": vaultic.ErrForbidden}

	for _, sc := range sp.Scenarios {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			post("/__control/reset", nil)
			opts := vaultic.Options{
				ServerURL: base, Workspace: sp.Client.Workspace, Project: sp.Client.Project, Environment: sp.Client.Environment,
				Auth:            vaultic.ServiceToken(sp.Client.Token),
				RefreshInterval: time.Duration(sp.Client.RefreshIntervalSeconds) * time.Second,
				StaleIfError:    time.Duration(sp.Client.StaleIfErrorSeconds) * time.Second,
				Push:            sc.Push,
			}
			if sc.Consumer != nil {
				opts.Consumer = &vaultic.Consumer{Identifier: sc.Consumer.Identifier, Kind: sc.Consumer.Kind}
			}
			c, err := vaultic.New(opts)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			closed := false
			defer func() {
				if !closed {
					_ = c.Close(ctx)
				}
			}()

			for _, step := range sc.Steps {
				switch {
				case step["server"] != nil:
					post("/__control/set", step["server"])
				case step["emit"] != nil:
					post("/__control/emit", nil)
				case step["close"] != nil:
					if err := c.Close(ctx); err != nil {
						t.Fatal(err)
					}
					closed = true
				case step["stats"] != nil:
					if s := stats(); !subset(s, step["stats"]) {
						t.Fatalf("stats %v do not match %v", s, step["stats"])
					}
				case step["waitStats"] != nil:
					if !waitFor(func() bool { return subset(stats(), step["waitStats"]) }) {
						t.Fatalf("stats %v never matched %v", stats(), step["waitStats"])
					}
				case step["waitGet"] != nil:
					wg := step["waitGet"].(map[string]any)
					if !waitFor(func() bool {
						v, ok, err := c.TryGet(ctx, wg["key"].(string))
						return err == nil && ok && v == wg["expect"]
					}) {
						t.Fatalf("get %v never became %v", wg["key"], wg["expect"])
					}
				default:
					key, _ := step["key"].(string)
					var got any
					var callErr error
					switch step["op"] {
					case "get":
						got, callErr = c.Get(ctx, key)
					case "tryGet":
						v, ok, e := c.TryGet(ctx, key)
						callErr = e
						if ok {
							got = v
						}
					case "getAll":
						m, e := c.GetAll(ctx)
						callErr = e
						out := map[string]any{}
						for k, v := range m {
							out[k] = v
						}
						got = out
					case "refresh":
						got, callErr = c.Refresh(ctx)
					case "getPrevious":
						got, callErr = c.GetPrevious(ctx, key)
					case "lease":
						l, e := c.Lease(ctx, key, vaultic.LeaseOptions{})
						callErr = e
						if l != nil {
							m := map[string]any{}
							for k, v := range l.Value {
								m[k] = v
							}
							got = m
						}
					default:
						t.Fatalf("unknown op %v", step["op"])
					}
					if want, ok := step["error"].(string); ok {
						if want == "Any" {
							if callErr == nil {
								t.Fatalf("op %v: want an error, got none", step["op"])
							}
							continue
						}
						if !errors.Is(callErr, sentinels[want]) {
							t.Fatalf("op %v: want %s error, got %v", step["op"], want, callErr)
						}
						continue
					}
					if callErr != nil {
						t.Fatalf("op %v: %v", step["op"], callErr)
					}
					if !reflect.DeepEqual(got, step["expect"]) {
						t.Fatalf("op %v %s: got %#v want %#v", step["op"], key, got, step["expect"])
					}
				}
			}
		})
	}
}
