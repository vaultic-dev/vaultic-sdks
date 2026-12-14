package vaultic

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// LeaseOptions for Client.Lease.
type LeaseOptions struct {
	TTL      string // e.g. "15m"; server default if empty
	Consumer string // free-form label for who holds the lease
}

// Lease is a dynamic-secret lease, auto-renewed until Revoke or Client.Close.
type Lease struct {
	ID    string
	Value map[string]string // the issued credential, e.g. username/password; never logged by this SDK

	c      *Client
	mu     sync.Mutex
	expiry time.Time
	maxExp time.Time
	done   bool
	stop   chan struct{}
}

// ExpiresAt is the current expiry; it moves forward as the lease renews.
func (l *Lease) ExpiresAt() time.Time { l.mu.Lock(); defer l.mu.Unlock(); return l.expiry }

// MaxExpiresAt is the hard end of the lease's lifetime.
func (l *Lease) MaxExpiresAt() time.Time { return l.maxExp }

// String never prints the credential.
func (l *Lease) String() string { return "Lease(" + l.ID + ", value=<redacted>)" }

// Lease issues a lease for the dynamic secret `key`, renewing at ~2/3 of the remaining TTL.
func (c *Client) Lease(ctx context.Context, key string, o LeaseOptions) (*Lease, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	body := map[string]string{}
	if o.TTL != "" {
		body["ttl"] = o.TTL
	}
	if o.Consumer != "" {
		body["consumer"] = o.Consumer
	}
	res, err := c.do(ctx, http.MethodPost, "/dynamic-secrets/"+url.PathEscape(key)+"/leases", nil, body)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var b struct {
		LeaseID      string            `json:"leaseId"`
		Value        map[string]string `json:"value"`
		ExpiresAt    time.Time         `json:"expiresAt"`
		MaxExpiresAt time.Time         `json:"maxExpiresAt"`
	}
	if err := json.NewDecoder(res.Body).Decode(&b); err != nil {
		return nil, err
	}
	l := &Lease{ID: b.LeaseID, Value: b.Value, c: c, expiry: b.ExpiresAt, maxExp: b.MaxExpiresAt, stop: make(chan struct{})}
	c.mu.Lock()
	c.leases[l] = struct{}{}
	c.mu.Unlock()
	go l.renewLoop()
	return l, nil
}

// transient reports whether a failed renewal is worth retrying: a network error, a request
// timeout, a rate limit or a server error. Anything else (revoked, expired, forbidden) is final.
func transient(err error) bool {
	var ve *Error
	if !errors.As(err, &ve) {
		return true
	}
	return ve.Status == 408 || ve.Status == 429 || ve.Status >= 500
}

// retryDelay is how soon to retry a failed renewal: 5 s, sooner as the expiry gets close.
func retryDelay(remaining time.Duration) time.Duration {
	d := remaining / 3
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}

func (l *Lease) renewLoop() {
	var retry time.Duration // set after a transient failure: try again soon without touching expiry
	for {
		l.mu.Lock()
		exp := l.expiry
		l.mu.Unlock()
		wait := retry
		if wait == 0 {
			if !exp.Before(l.maxExp) {
				return // at max lifetime; cannot extend
			}
			wait = time.Until(exp) * 2 / 3
			if wait < time.Second {
				wait = time.Second
			}
		}
		retry = 0
		select {
		case <-l.stop:
			return
		case <-l.c.bg.Done():
			return
		case <-time.After(wait):
		}
		ctx, cancel := context.WithTimeout(l.c.bg, 15*time.Second)
		res, err := l.c.do(ctx, http.MethodPost, "/leases/"+url.PathEscape(l.ID)+"/renew", nil, map[string]string{})
		if err != nil {
			cancel()
			l.c.report(err)
			if !transient(err) {
				return // server refused (revoked/expired/forbidden): stop renewing
			}
			if !time.Now().Before(exp) {
				return // the lease has expired: nothing left to renew
			}
			retry = retryDelay(time.Until(exp))
			continue
		}
		var b struct {
			ExpiresAt time.Time `json:"expiresAt"`
		}
		decodeErr := json.NewDecoder(res.Body).Decode(&b)
		res.Body.Close()
		cancel()
		if decodeErr != nil || b.ExpiresAt.IsZero() {
			// A renewal we cannot read is not a renewal: retry rather than spin on the old expiry.
			l.c.report(errors.New("vaultic: lease renewal response had no usable expiresAt"))
			if !time.Now().Before(exp) {
				return // the lease has expired: nothing left to renew
			}
			retry = retryDelay(time.Until(exp))
			continue
		}
		l.mu.Lock()
		l.expiry = b.ExpiresAt
		l.mu.Unlock()
	}
}

// Revoke ends the lease now and stops renewal. Safe to call more than once.
func (l *Lease) Revoke(ctx context.Context) error {
	l.mu.Lock()
	if l.done {
		l.mu.Unlock()
		return nil
	}
	l.done = true
	l.mu.Unlock()
	close(l.stop)
	l.c.mu.Lock()
	delete(l.c.leases, l)
	l.c.mu.Unlock()
	res, err := l.c.do(ctx, http.MethodDelete, "/leases/"+url.PathEscape(l.ID), nil, nil)
	if err != nil {
		return err
	}
	return res.Body.Close()
}
