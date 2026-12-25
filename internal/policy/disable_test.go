package policy

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"github.com/zachary9757/3x-abuse-guard/internal/panel"
	"github.com/zachary9757/3x-abuse-guard/internal/state"
)

type disableFake struct {
	disabled      map[string]bool
	readErr       error
	writeErr      error
	writeAccepted bool
	reads, writes int
}

func (f *disableFake) ClientDisabled(_ context.Context, email string) (bool, error) {
	f.reads++
	return f.disabled[email], f.readErr
}

func (f *disableFake) DisableClient(_ context.Context, email string) error {
	f.writes++
	if f.writeAccepted {
		f.disabled[email] = true
	}
	if f.writeErr != nil {
		return f.writeErr
	}
	f.disabled[email] = true
	return nil
}

func TestDisableQueueTimeoutReadsBackBeforeRetry(t *testing.T) {
	f := &disableFake{disabled: map[string]bool{}, writeErr: context.DeadlineExceeded, writeAccepted: true}
	q := disableFixture(t, filepath.Join(t.TempDir(), "state.db"), f)
	if err := q.Enqueue(notify.Event{Email: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	items, err := q.Status()
	if err != nil {
		t.Fatal(err)
	}
	if items[0].Status != "pending" || items[0].Failure != "panel_write_failed" {
		t.Fatalf("timeout: %+v", items)
	}
	items[0].NextAt = time.Now().Add(-time.Second)
	if err := q.store.SaveDisable(items[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	items, err = q.Status()
	if err != nil {
		t.Fatal(err)
	}
	if items[0].Status != "succeeded" || f.writes != 1 || f.reads != 2 {
		t.Fatalf("readback: %+v writes=%d reads=%d", items, f.writes, f.reads)
	}
}

func disableFixture(t *testing.T, path string, f disablePanel) *DisableQueue {
	t.Helper()
	s, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return NewDisableQueue(s, f, time.Hour, log.New(io.Discard, "", 0))
}

func TestDisableQueueRecoversAndReadsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	f := &disableFake{disabled: map[string]bool{}}
	q := disableFixture(t, path, f)
	if err := q.Enqueue(notify.Event{Email: "alice", Kind: "torrent"}); err != nil {
		t.Fatal(err)
	}
	// The panel may have accepted the write before this process was restarted.
	f.disabled["alice"] = true
	q = disableFixture(t, path, f)
	var sent []notify.Event
	deliver := func(e notify.Event, _ func(error)) { sent = append(sent, e) }
	if _, err := q.processDue(context.Background(), deliver); err != nil {
		t.Fatal(err)
	}
	items, err := q.Status()
	if err != nil {
		t.Fatal(err)
	}
	if f.reads != 1 || f.writes != 0 || len(items) != 1 || items[0].Status != "succeeded" || items[0].Attempts != 1 {
		t.Fatalf("state=%+v reads=%d writes=%d", items, f.reads, f.writes)
	}
	if len(sent) != 1 || sent[0].Action != "client_disabled" || sent[0].Reason == "" {
		t.Fatalf("notification: %+v", sent)
	}
}

func TestDisableQueueReadFailureNeverWrites(t *testing.T) {
	q := disableFixture(t, filepath.Join(t.TempDir(), "state.db"), &disableFake{disabled: map[string]bool{}, readErr: errors.New("secret panel response")})
	f := q.client.(*disableFake)
	if err := q.Enqueue(notify.Event{Email: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	items, err := q.Status()
	if err != nil {
		t.Fatal(err)
	}
	if f.writes != 0 || items[0].Status != "pending" || items[0].Attempts != 1 || items[0].Failure != "panel_read_failed" {
		t.Fatalf("state=%+v writes=%d", items, f.writes)
	}
}

func TestDisableQueueFinalFailureIsRetained(t *testing.T) {
	f := &disableFake{disabled: map[string]bool{}, readErr: errors.New("secret panel response")}
	q := disableFixture(t, filepath.Join(t.TempDir(), "state.db"), f)
	if err := q.Enqueue(notify.Event{Email: "alice"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxDisableAttempts; i++ {
		items, err := q.Status()
		if err != nil {
			t.Fatal(err)
		}
		items[0].NextAt = time.Now().Add(-time.Second)
		if err := q.store.SaveDisable(items[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := q.processDue(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	items, err := q.Status()
	if err != nil {
		t.Fatal(err)
	}
	if items[0].Status != "failed" || items[0].Attempts != maxDisableAttempts || items[0].Failure != "panel_read_failed" || f.writes != 0 {
		t.Fatalf("final state: %+v", items)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if f.reads != maxDisableAttempts {
		t.Fatalf("retried terminal request: %d", f.reads)
	}
	f.readErr = nil
	if err := q.Enqueue(items[0].Event); err != nil {
		t.Fatal(err)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if f.reads != maxDisableAttempts {
		t.Fatal("duplicate finding started another retry cycle")
	}
	if err := q.Enqueue(notify.Event{Email: "alice", Timestamp: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if f.writes != 1 || !f.disabled["alice"] {
		t.Fatal("fresh finding suppressed after recovery")
	}
}

func TestDisableQueueWriteFailureDoesNotDelayOtherAccount(t *testing.T) {
	f := &disableFake{disabled: map[string]bool{}, writeErr: errors.New("secret panel response")}
	q := disableFixture(t, filepath.Join(t.TempDir(), "state.db"), f)
	for _, email := range []string{"alice", "bob"} {
		if err := q.Enqueue(notify.Event{Email: email}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	items, err := q.Status()
	if err != nil {
		t.Fatal(err)
	}
	if f.writes != 2 || len(items) != 2 || items[0].Attempts != 1 || items[1].Attempts != 1 {
		t.Fatalf("state=%+v writes=%d", items, f.writes)
	}
	for _, item := range items {
		if item.Failure != "panel_write_failed" {
			t.Fatalf("raw failure stored: %+v", item)
		}
	}
}

func TestDisableQueueStopsWhenPolicyChangesAndExpires(t *testing.T) {
	f := &disableFake{disabled: map[string]bool{}}
	q := disableFixture(t, filepath.Join(t.TempDir(), "state.db"), f)
	if err := q.Enqueue(notify.Event{Email: "alice"}); err != nil {
		t.Fatal(err)
	}
	q.Allow = func(notify.Event) bool { return false }
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	items, _ := q.Status()
	if items[0].Status != "stopped" || f.reads != 0 {
		t.Fatalf("stopped: %+v", items)
	}
	q.Allow = nil
	if err := q.Enqueue(notify.Event{Email: "bob"}); err != nil {
		t.Fatal(err)
	}
	items, _ = q.Status()
	for _, item := range items {
		if item.Event.Email == "bob" {
			item.ExpiresAt = time.Now().Add(-time.Second)
			if err := q.store.SaveDisable(item); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := q.processDue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	items, _ = q.Status()
	if items[1].Status != "expired" || f.reads != 0 {
		t.Fatalf("expired: %+v", items)
	}
}

func TestDisableQueueNodeApplyReport(t *testing.T) {
	for _, tc := range []struct {
		name, result, status, category, message string
	}{
		{"applied", `"changed":1,"nodeResults":[{"nodeId":3,"status":"applied"}]`, "succeeded", "", "面板已接受"},
		{"summary", `"changed":1,"nodePending":true`, "succeeded", "node_apply_pending", "等待"},
		{"pending", `"changed":1,"nodeResults":[{"nodeId":3,"status":"pending","reason":"secret"}]`, "succeeded", "node_apply_pending", "等待"},
		{"failed", `"changed":1,"nodePending":true,"nodeResults":[{"nodeId":2,"status":"pending"},{"nodeId":3,"status":"failed","reason":"secret"}]`, "succeeded", "node_apply_failed", "节点应用失败"},
		{"unknown", `"changed":1,"nodeResults":[{"status":"secret"}]`, "succeeded", "node_apply_pending", "等待"},
		{"skipped", `"changed":1,"skipped":[{"email":"alice","reason":"secret"}],"nodePending":true`, "pending", "panel_write_failed", ""},
		{"unchanged", `"changed":0,"nodePending":true`, "pending", "panel_write_failed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/panel/api/clients/get/alice":
					w.Write([]byte(`{"success":true,"obj":{"client":{"enable":true}}}`))
				case "/panel/api/clients/bulkDisable":
					writes++
					w.Write([]byte(`{"success":true,"obj":{` + tc.result + `}}`))
				default:
					t.Errorf("unexpected API %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client, err := panel.New(server.URL, "token", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "state.db")
			var sent []notify.Event
			deliver := func(e notify.Event, _ func(error)) { sent = append(sent, e) }
			passes := 1
			if tc.status == "succeeded" {
				passes++ // Reopen the store and test deduplication.
			}
			for i := 0; i < passes; i++ {
				q := disableFixture(t, path, client)
				if err := q.Enqueue(notify.Event{Email: "alice"}); err != nil {
					t.Fatal(err)
				}
				if _, err := q.processDue(context.Background(), deliver); err != nil {
					t.Fatal(err)
				}
				items, err := q.Status()
				if err != nil || len(items) != 1 || items[0].Status != tc.status || items[0].Failure != tc.category || items[0].Attempts != 1 {
					t.Fatalf("unexpected queue state: %+v err=%v", items, err)
				}
			}
			if writes != 1 {
				t.Fatalf("writes=%d", writes)
			}
			if tc.message == "" && len(sent) != 0 || tc.message != "" && (len(sent) != 1 || sent[0].Action != "client_disabled" || !strings.Contains(sent[0].Reason, tc.message) || strings.Contains(sent[0].Reason, "secret")) {
				t.Fatalf("unexpected notification: %+v", sent)
			}
		})
	}
}

func TestSynchronousNodeApplyWarningDoesNotRepeatWrite(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	client := &disableFake{writeErr: panel.ErrNodeApplyFailed}
	n := &recordingNotifier{}
	e := NewEngine(Config{Window: time.Hour, NoopFirewall: true, Profiles: map[string]Profile{"default": {Name: "default", DisableClientScore: 100}}}, store, nil, client, n, nil)
	ev := logwatch.Event{Time: time.Now(), Kind: logwatch.KindTorrent, Email: "alice", Outbound: "TORRENT"}
	for i := 0; i < 2; i++ {
		if err := e.Handle(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
		ev.Time = ev.Time.Add(time.Second)
	}
	if client.writes != 1 || len(n.events) != 1 || !strings.Contains(n.events[0].Reason, "节点应用失败") {
		t.Fatalf("writes=%d events=%+v", client.writes, n.events)
	}
}
