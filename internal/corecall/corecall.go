// Package corecall sends requests to bree-core, once more when the connection
// fails the way it does while a core pod restarts. A reply, of any status, is
// never retried.
package corecall

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"syscall"
	"time"
)

// Retry says which connection failures a call may be repeated after.
type Retry int

const (
	// OnRefused retries only when the core never received the request.
	OnRefused Retry = iota
	// OnRefusedOrReset also retries a reset connection, after which the core
	// may have handled the request: only for calls safe to repeat.
	OnRefusedOrReset
)

// Pause is the wait before the second attempt.
var Pause = 200 * time.Millisecond

// Do sends req, and resends it once if its connection was refused (or reset,
// with OnRefusedOrReset) and req's context still allows. A request with a body
// must have GetBody.
func Do(c *http.Client, req *http.Request, retry Retry) (*http.Response, error) {
	resp, err := c.Do(req)
	if err == nil || !retryable(err, retry) {
		return resp, err
	}
	ctx := req.Context()
	if req.Body != nil && req.GetBody == nil {
		return nil, err
	}
	slog.WarnContext(ctx, "bree-core connection failed; retrying once", "path", req.URL.Path, "error", err)
	t := time.NewTimer(Pause)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return nil, err
	case <-t.C:
	}
	again := req.Clone(ctx)
	if req.GetBody != nil {
		body, berr := req.GetBody()
		if berr != nil {
			return nil, err
		}
		again.Body = body
	}
	return c.Do(again)
}

func retryable(err error, retry Retry) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	if Refused(err) {
		return true
	}
	return retry == OnRefusedOrReset && Reset(err)
}

// Refused reports whether a connection was refused: nothing was sent.
func Refused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

// Reset reports whether an open connection broke before a reply arrived.
func Reset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
