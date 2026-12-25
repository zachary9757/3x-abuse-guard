package policy

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"github.com/zachary9757/3x-abuse-guard/internal/panel"
	"github.com/zachary9757/3x-abuse-guard/internal/state"
)

type disablePanel interface {
	DisableClient(ctx context.Context, email string) error
	ClientDisabled(ctx context.Context, email string) (bool, error)
}

const maxDisableAttempts = 5

// DisableQueue persists requests before returning to the event collector.
// Run performs one panel operation at a time; retries are scheduled per account.
type DisableQueue struct {
	store  *state.Store
	client disablePanel
	window time.Duration
	logger *log.Logger
	wake   chan struct{}
	Allow  func(notify.Event) bool
	Scope  string
}

func NewDisableQueue(store *state.Store, client disablePanel, window time.Duration, logger *log.Logger) *DisableQueue {
	if window <= 0 {
		window = time.Hour
	}
	if logger == nil {
		logger = log.Default()
	}
	return &DisableQueue{store: store, client: client, window: window, logger: logger, wake: make(chan struct{}, 1)}
}

func (q *DisableQueue) Enqueue(event notify.Event) error {
	if q == nil || q.store == nil || q.client == nil {
		return errors.New("disable queue is not configured")
	}
	if event.Email == "" {
		return errors.New("disable email is required")
	}
	if q.Allow != nil && !q.Allow(event) {
		return errors.New("disable request is no longer allowed")
	}
	now := time.Now()
	if event.Timestamp.IsZero() {
		event.Timestamp = now
	}
	added, err := q.store.EnqueueDisable(state.DisableRecord{
		Scope: q.Scope, Event: event, Status: "pending", CreatedAt: now, NextAt: now,
		ExpiresAt: event.Timestamp.Add(q.window), UpdatedAt: now,
	})
	if err == nil && added {
		select {
		case q.wake <- struct{}{}:
		default:
		}
	}
	return err
}

// Status is suitable for a status command; records include attempts and fixed
// failure categories but no raw panel errors.
func (q *DisableQueue) Status() ([]state.DisableRecord, error) {
	if q == nil || q.store == nil {
		return nil, errors.New("disable queue is not configured")
	}
	return q.store.ListDisables()
}

func (q *DisableQueue) Run(ctx context.Context, deliver notify.Delivery) {
	if q == nil || q.store == nil || q.client == nil {
		return
	}
	pruneTicker := time.NewTicker(time.Hour)
	defer pruneTicker.Stop()
	if err := q.store.PruneDisables(time.Now()); err != nil {
		q.logger.Print("disable queue pruning failed")
	}
	for ctx.Err() == nil {
		delay, err := q.processDue(ctx, deliver)
		if err != nil {
			q.logger.Print("disable queue state operation failed")
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-q.wake:
		case <-timer.C:
		case <-pruneTicker.C:
			if err := q.store.PruneDisables(time.Now()); err != nil {
				q.logger.Print("disable queue pruning failed")
			}
		}
		timer.Stop()
	}
}

func (q *DisableQueue) processDue(ctx context.Context, deliver notify.Delivery) (time.Duration, error) {
	records, err := q.store.ListDisables()
	if err != nil {
		return 0, err
	}
	next := time.Hour
	for _, rec := range records {
		if rec.Status != "pending" {
			continue
		}
		if ctx.Err() != nil {
			return next, nil
		}
		switch {
		case q.Scope != rec.Scope || (q.Allow != nil && !q.Allow(rec.Event)):
			err = q.finish(rec, "stopped", "policy_changed", deliver)
		case !rec.ExpiresAt.After(time.Now()):
			err = q.finish(rec, "expired", "retry_window_expired", deliver)
		case rec.Attempts >= maxDisableAttempts:
			err = q.finish(rec, "failed", "retry_limit_reached", deliver)
		case rec.NextAt.After(time.Now()):
			next = min(next, time.Until(rec.NextAt), time.Until(rec.ExpiresAt))
		default:
			err = q.attempt(ctx, rec, deliver)
			next = min(next, time.Second)
		}
		if err != nil {
			return next, err
		}
	}
	return next, nil
}

func (q *DisableQueue) attempt(ctx context.Context, rec state.DisableRecord, deliver notify.Delivery) error {
	// Always read before writing: this covers uncertain responses and a crash
	// between a successful panel write and the durable success update.
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	disabled, err := q.client.ClientDisabled(checkCtx, rec.Event.Email)
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return q.retry(rec, "panel_read_failed", deliver)
	}
	if disabled {
		return q.finish(rec, "succeeded", "", deliver)
	}
	if q.Scope != rec.Scope || (q.Allow != nil && !q.Allow(rec.Event)) {
		return q.finish(rec, "stopped", "policy_changed", deliver)
	}
	if !rec.ExpiresAt.After(time.Now()) {
		return q.finish(rec, "expired", "retry_window_expired", deliver)
	}
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = q.client.DisableClient(writeCtx, rec.Event.Email)
	cancel()
	if warning := nodeApplyWarning(err); warning != "" {
		q.logger.Printf("panel accepted disable, %s", warning)
		return q.finish(rec, "succeeded", warning, deliver)
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return q.retry(rec, "panel_write_failed", deliver)
	}
	return q.finish(rec, "succeeded", "", deliver)
}

func nodeApplyWarning(err error) string {
	switch {
	case errors.Is(err, panel.ErrNodeApplyFailed):
		return panel.ErrNodeApplyFailed.Error()
	case errors.Is(err, panel.ErrNodeApplyPending):
		return panel.ErrNodeApplyPending.Error()
	}
	return ""
}

func nodeApplyReason(warning, fallback string) string {
	switch warning {
	case panel.ErrNodeApplyFailed.Error():
		return "面板已接受禁用请求，部分节点应用失败，请核查节点同步和现有会话"
	case panel.ErrNodeApplyPending.Error():
		return "面板已接受禁用请求，仍在等待节点确认，请核查节点同步和现有会话"
	}
	return fallback
}

func (q *DisableQueue) retry(rec state.DisableRecord, category string, deliver notify.Delivery) error {
	rec.Attempts++
	if rec.Attempts >= maxDisableAttempts || !rec.ExpiresAt.After(time.Now()) {
		return q.finish(rec, "failed", category, deliver)
	}
	rec.Failure = category
	rec.UpdatedAt = time.Now()
	rec.NextAt = rec.UpdatedAt.Add(time.Second * time.Duration(1<<(rec.Attempts-1)))
	return q.store.SaveDisable(rec)
}

func (q *DisableQueue) finish(rec state.DisableRecord, status, failure string, deliver notify.Delivery) error {
	rec.Status, rec.Failure, rec.UpdatedAt = status, failure, time.Now()
	if status == "succeeded" {
		rec.Attempts++
	}
	if err := q.store.SaveDisable(rec); err != nil {
		return err
	}
	if deliver == nil {
		return nil
	}
	if status == "succeeded" {
		event := rec.Event
		event.Action = "client_disabled"
		event.Timestamp = time.Now()
		event.Reason = nodeApplyReason(failure, "面板已接受禁用请求或账号已停用。节点状态与现有会话仍需核验")
		deliver(event, func(error) { q.logger.Print("disable notification delivery failed") })
	} else if status == "failed" || status == "expired" {
		event := rec.Event
		event.Action = "client_disable_failed"
		event.Timestamp = time.Now()
		event.Reason = "面板禁用未确认 (" + failure + ")，请人工核查"
		deliver(event, func(error) { q.logger.Print("disable failure notification delivery failed") })
	}
	return nil
}
