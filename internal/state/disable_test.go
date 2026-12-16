package state

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"go.etcd.io/bbolt"
)

func TestDisablePersistenceAndDedup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rec := DisableRecord{Event: notify.Event{Email: "alice"}, Status: "pending", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}
	added, err := s.EnqueueDisable(rec)
	if err != nil || !added {
		t.Fatalf("first enqueue: %v %v", added, err)
	}
	added, err = s.EnqueueDisable(rec)
	if err != nil || added {
		t.Fatalf("duplicate enqueue: %v %v", added, err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	items, err := reopened.ListDisables()
	if err != nil || len(items) != 1 || items[0].Event.Email != "alice" {
		t.Fatalf("reopened: %+v %v", items, err)
	}
	items[0].Status, items[0].Attempts = "failed", 5
	items[0].UpdatedAt = now.Add(-8 * 24 * time.Hour)
	if err := reopened.SaveDisable(items[0]); err != nil {
		t.Fatal(err)
	}
	if err := reopened.PruneDisables(now); err != nil {
		t.Fatal(err)
	}
	items, err = reopened.ListDisables()
	if err != nil || len(items) != 0 {
		t.Fatalf("pruned: %+v %v", items, err)
	}
}

func TestDisableQueueCapacity(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(disableBucket)
		if err != nil {
			return err
		}
		for i := 0; i < disableLimit; i++ {
			if err := bucket.Put(u64(uint64(i)), []byte(`{"status":"pending"}`)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueDisable(DisableRecord{Event: notify.Event{Email: "overflow"}}); !errors.Is(err, ErrDisableQueueFull) {
		t.Fatalf("capacity: %v", err)
	}
	if err := s.update(func(tx *bbolt.Tx) error {
		return tx.Bucket(disableBucket).Put(u64(0), []byte(`{"status":"succeeded","updated_at":"`+time.Now().Format(time.RFC3339)+`"}`))
	}); err != nil {
		t.Fatal(err)
	}
	if added, err := s.EnqueueDisable(DisableRecord{Event: notify.Event{Email: "fresh"}, Status: "pending"}); err != nil || !added {
		t.Fatalf("old terminal actions blocked a new account: %v", err)
	}
}

func TestDisableDedupEndsWithPolicyWindow(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rec := DisableRecord{Event: notify.Event{Email: "alice"}, Status: "succeeded", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, err := s.EnqueueDisable(rec); err != nil {
		t.Fatal(err)
	}
	rec.Status = "pending"
	if added, err := s.EnqueueDisable(rec); err != nil || added {
		t.Fatal("duplicate in window")
	}
	rec.CreatedAt = now.Add(2 * time.Hour)
	if added, err := s.EnqueueDisable(rec); err != nil || !added {
		t.Fatal("new request suppressed after window")
	}
}
