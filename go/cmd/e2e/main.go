// Real-server end-to-end driver, run by Vaultic's packages/server/test/sdk-e2e.test.ts.
// Line protocol on stdout/stdin: READY, <stdin CHANGED>, OK, PUSH_READY, PUSH_OK, LEASE_OK <id>, LEASE_REVOKED, WL_OK.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"time"

	vaultic "github.com/vaultic-dev/vaultic-sdks/go"
)

func must(err error) {
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
}
func check(ok bool, msg string) {
	if !ok {
		must(fmt.Errorf("%s", msg))
	}
}

func mk(auth vaultic.AuthProvider, push bool, refresh time.Duration, consumer *vaultic.Consumer) *vaultic.Client {
	c, err := vaultic.New(vaultic.Options{ServerURL: os.Getenv("URL"), Workspace: os.Getenv("WS"), Project: os.Getenv("PROJECT"),
		Environment: os.Getenv("ENVN"), Auth: auth, Push: push, RefreshInterval: refresh, Consumer: consumer})
	must(err)
	return c
}

func until(fn func() bool) {
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	must(fmt.Errorf("timeout"))
}

func main() {
	ctx := context.Background()
	tok := vaultic.ServiceToken(os.Getenv("TOKEN"))

	c := mk(tok, false, 0, &vaultic.Consumer{Identifier: "e2e/go"})
	v, err := c.Get(ctx, "A")
	must(err)
	check(v == "v1", "bad initial")
	ch, err := c.Refresh(ctx)
	must(err)
	check(!ch, "unexpected change")
	fmt.Println("READY")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if sc.Text() == "CHANGED" {
			break
		}
	}
	ch, err = c.Refresh(ctx)
	must(err)
	v, err = c.Get(ctx, "A")
	must(err)
	check(ch && v == "v2", "bad updated")
	_ = c.Close(ctx)
	fmt.Println("OK")

	p := mk(tok, true, time.Hour, nil)
	v, err = p.Get(ctx, "A")
	must(err)
	check(v == "v2", "push initial")
	fmt.Println("PUSH_READY")
	until(func() bool { v, _, _ := p.TryGet(ctx, "A"); return v == "v3" })
	_ = p.Close(ctx)
	fmt.Println("PUSH_OK")

	l := mk(tok, false, 0, nil)
	lease, err := l.Lease(ctx, os.Getenv("LEASE_KEY"), vaultic.LeaseOptions{TTL: "10m"})
	must(err)
	check(len(lease.Value) > 0, "empty lease")
	fmt.Println("LEASE_OK " + lease.ID)
	must(lease.Revoke(ctx))
	_ = l.Close(ctx)
	fmt.Println("LEASE_REVOKED")

	w := mk(vaultic.WorkloadIdentity(vaultic.WorkloadIdentityOptions{Provider: os.Getenv("PROVIDER")}), false, 0, nil)
	v, err = w.Get(ctx, "A")
	must(err)
	check(v == "v3", "workload get")
	_ = w.Close(ctx)
	fmt.Println("WL_OK")
}
