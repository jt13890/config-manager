package client

import (
	"context"
	"encoding/json"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/jt13890/config-manager/internal/agent/apply"
	"github.com/jt13890/config-manager/internal/agent/update"
	"github.com/jt13890/config-manager/internal/shared/protocol"
)

const maxPending = 100

// Loop is the agent's main cycle.
type Loop struct {
	Client *Client
	Engine *apply.Engine
	Info   protocol.CheckinRequest // static host facts
	Log    *slog.Logger
	Wait   int // long-poll seconds
	// Updater is nil if self-update is not available.
	Updater *update.Updater

	revision string
	pending  []protocol.Result // kept on disk until the server has them
	drift    []protocol.Drift
	failures int
}

// Backoff grows from 1s to 5m with jitter.
func Backoff(failures int) time.Duration {
	d := time.Second << min(max(failures-1, 0), 9)
	d = min(d, 5*time.Minute)
	return d/2 + rand.N(d/2+1)
}

func jitter(d time.Duration) time.Duration { return d*3/4 + rand.N(d/2+1) }

func (l *Loop) pendingPath() string { return filepath.Join(l.Engine.StateDir, "results.json") }

func (l *Loop) queue(r ...protocol.Result) {
	l.pending = append(l.pending, r...)
	if n := len(l.pending); n > maxPending {
		l.pending = l.pending[n-maxPending:]
	}
	data, err := json.Marshal(l.pending)
	if err == nil {
		err = apply.WriteAtomic(l.pendingPath(), data, 0o600)
	}
	if err != nil {
		l.Log.Error("cannot save results", "error", err)
	}
}

// Start recovers from an interrupted apply and reloads unsent results.
func (l *Loop) Start(ctx context.Context) {
	if data, err := os.ReadFile(l.pendingPath()); err == nil {
		if err := json.Unmarshal(data, &l.pending); err != nil {
			l.Log.Warn("discarding unreadable results", "error", err)
		}
	}
	r, err := l.Engine.Recover(ctx)
	if r != nil {
		l.queue(*r)
	}
	if err != nil {
		l.Log.Error("recovery failed", "error", err)
	}
}

// Once performs one check-in and applies the reply. It returns how long to
// wait before the next one. On any connection failure nothing on the host is
// touched.
func (l *Loop) Once(ctx context.Context) (time.Duration, error) {
	if l.Client.NeedsRenewal(time.Now()) {
		if err := l.Client.Renew(ctx); err != nil {
			l.Log.Warn("certificate renewal failed", "error", err)
		} else {
			l.Log.Info("certificate renewed", "expires", l.Client.Leaf.NotAfter)
		}
	}
	files, err := l.Engine.ManagedHashes()
	if err != nil {
		return l.fail(err)
	}
	req := l.Info
	req.Files, req.Drift, req.Results, req.Revision = files, l.drift, l.pending, l.revision
	req.WaitSeconds = l.Wait
	if len(req.Results) > 0 {
		req.WaitSeconds = 0
	}
	resp, err := l.Client.Checkin(ctx, req)
	if err != nil {
		return l.fail(err)
	}
	sent := len(req.Results)
	l.pending = l.pending[sent:]
	l.queue()
	if l.Updater != nil {
		r, err := l.Updater.Confirm()
		if err != nil {
			l.Log.Error("update confirmation failed", "error", err)
		}
		if r != nil {
			l.queue(*r)
			l.Log.Info("update result", "status", r.Status, "message", r.Message)
		}
	}
	if resp.Renew {
		if err := l.Client.Renew(ctx); err != nil {
			l.Log.Warn("certificate renewal failed", "error", err)
		} else {
			l.Log.Info("certificate renewed on request", "expires", l.Client.Leaf.NotAfter)
		}
	}

	out, err := l.Engine.Run(ctx, resp.Services, l.Client.Blob)
	l.drift = out.Drift
	l.queue(out.Results...)
	for _, r := range out.Results {
		l.Log.Info("apply result", "service", r.Service, "status", r.Status, "message", r.Message)
	}
	if err != nil {
		return l.fail(err)
	}
	l.revision = resp.Revision
	if l.Updater != nil && resp.Update != nil {
		r, err := l.Updater.Start(ctx, *resp.Update, l.Client.Release)
		if r != nil {
			l.queue(*r)
			out.Results = append(out.Results, *r)
			l.Log.Warn("update result", "status", r.Status, "message", r.Message)
		}
		if err != nil {
			return l.fail(err)
		}
	}
	for _, r := range out.Results {
		if r.Status == protocol.StatusError {
			l.failures++ // retryable: do not spin
			return Backoff(l.failures), nil
		}
	}
	l.failures = 0
	if len(out.Results) > 0 {
		return 0, nil // report promptly
	}
	poll := time.Duration(resp.PollSeconds) * time.Second
	if poll < time.Second {
		poll = 30 * time.Second
	}
	return jitter(poll), nil
}

func (l *Loop) fail(err error) (time.Duration, error) {
	l.failures++
	return Backoff(l.failures), err
}

// Run cycles until the context is cancelled.
func (l *Loop) Run(ctx context.Context) {
	l.Start(ctx)
	for ctx.Err() == nil {
		delay, err := l.Once(ctx)
		if err != nil && ctx.Err() == nil {
			l.Log.Warn("check-in cycle failed; keeping current configuration", "error", err, "retry_in", delay.String())
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
}
