package vaultic

import (
	"bufio"
	"errors"
	"net/http"
	"strings"
	"time"
)

// pushLoop subscribes to the SSE change stream; any `change` event triggers an immediate
// conditional re-fetch. Polling keeps running as a fallback.
func (c *Client) pushLoop() {
	attempt := 0
	force := false // the stream was rejected with 401: mint a fresh token for the next attempt
	for c.bg.Err() == nil {
		err := c.streamOnce(&attempt, force)
		force = false
		if c.bg.Err() != nil {
			return
		}
		c.report(err)
		var ve *Error
		if errors.As(err, &ve) && (ve.Status == 403 || ve.Status == 404) {
			return // the server doesn't offer the stream; polling covers it
		}
		if errors.As(err, &ve) && ve.Status == 401 {
			force = true
		}
		attempt++
		wait := time.Duration(1<<min(attempt, 5)) * time.Second
		select {
		case <-c.bg.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (c *Client) streamOnce(attempt *int, force bool) error {
	ac := AuthContext{ServerURL: c.serverURL, Workspace: c.workspace, HTTP: c.http}
	tok, err := c.auth.Token(c.bg, ac, force)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(c.bg, http.MethodGet, c.serverURL+c.envPath("/events"), nil)
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "Bearer "+tok)
	req.Header.Set("accept", "text/event-stream")
	req.Header.Set("x-vaultic-source", "sdk-go")
	// The stream is long-lived: use a client with no overall timeout (connection setup is still bounded by the transport).
	streamer := *c.http
	streamer.Timeout = 0
	res, err := streamer.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		return errorFromResponse(res.StatusCode, nil)
	}
	*attempt = 0
	sc := bufio.NewScanner(res.Body)
	event := ""
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case line == "":
			if event == "change" {
				if err := c.refreshOnce(c.bg, false); err != nil {
					c.report(err)
				}
			}
			event = ""
		}
	}
	return sc.Err()
}
