package state

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

func TestStoreEventsAndBans(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now()
	if _, err := store.RecordEvent(EventRecord{
		Kind:      "torrent",
		Email:     "alice",
		SourceIP:  "198.51.100.10",
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	count, err := store.CountEvents("alice", "torrent", now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count = %d", count)
	}
	if _, err := store.RecordEvent(EventRecord{
		Kind:      "port_scan",
		Score:     80,
		Profile:   "heuristic",
		Email:     "alice",
		SourceIP:  "198.51.100.11",
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	score, err := store.SumScores(ScoreQuery{Email: "alice", Profile: "heuristic", Since: now.Add(-time.Minute), Through: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if score != 80 {
		t.Fatalf("score = %d", score)
	}
	score, err = store.SumScores(ScoreQuery{Email: "alice", Profile: "default", Since: now.Add(-time.Minute), Through: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if score != 0 {
		t.Fatalf("default score = %d", score)
	}
	score, err = store.SumScores(ScoreQuery{Email: "alice", Profile: "heuristic", Kind: "torrent", Since: now.Add(-time.Minute), Through: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if score != 0 {
		t.Fatalf("torrent heuristic score = %d", score)
	}

	if err := store.UpsertBan(BanRecord{
		IP:        "198.51.100.10",
		Email:     "alice",
		Reason:    "torrent",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	bans, err := store.ListBans(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(bans) != 1 {
		t.Fatalf("len(bans) = %d", len(bans))
	}
}

func TestSumScoresIndexBoundariesAndCleanup(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	records := []EventRecord{
		{Email: "alice", SourceIP: "1.1.1.1", Profile: "p", Score: 1, CreatedAt: base.Add(-time.Nanosecond)},
		{Email: "alice", SourceIP: "1.1.1.1", Profile: "p", Kind: "a", Score: 2, CreatedAt: base},
		{Email: "alice", SourceIP: "2.2.2.2", Profile: "p", Kind: "a", Score: 3, CreatedAt: base},
		{Email: "alice", Profile: "p", Kind: "b", Score: 4, CreatedAt: base.Add(time.Nanosecond)},
		{Email: "alice", Profile: "p", Score: 8, Observed: true, CreatedAt: base},
		{Email: "other", Profile: "p", Score: 16, CreatedAt: base},
		{SourceIP: "1.1.1.1", Profile: "p", Score: 32, CreatedAt: base},
		{SourceIP: "2.2.2.2", Profile: "p", Score: 64, CreatedAt: base},
	}
	for _, rec := range records {
		if _, err := store.RecordEvent(rec); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		q    ScoreQuery
		want int
	}{
		{ScoreQuery{Email: "alice", Profile: "p", Since: base, Through: base}, 5},
		{ScoreQuery{Email: "alice", Profile: "p", Kind: "a", Since: base, Through: base}, 5},
		{ScoreQuery{Email: "alice", Profile: "p", Since: base, Through: base.Add(time.Nanosecond)}, 9},
		{ScoreQuery{Email: "alice", Profile: "p", Observed: true, Since: base, Through: base}, 8},
		{ScoreQuery{SourceIP: "1.1.1.1", Profile: "p", Since: base, Through: base}, 32},
	} {
		got, err := store.SumScores(tc.q)
		if err != nil || got != tc.want {
			t.Fatalf("query %+v: score %d, error %v; want %d", tc.q, got, err, tc.want)
		}
	}
	deleted, err := store.DeleteEventsBefore(base.Add(time.Nanosecond))
	if err != nil || deleted != 7 {
		t.Fatalf("deleted %d, error %v", deleted, err)
	}
	got, err := store.SumScores(ScoreQuery{Email: "alice", Profile: "p", Since: base, Through: base.Add(time.Nanosecond)})
	if err != nil || got != 4 {
		t.Fatalf("score after cleanup %d, error %v", got, err)
	}
	deleted, err = store.DeleteEventsBefore(base.Add(2 * time.Nanosecond))
	if err != nil || deleted != 1 {
		t.Fatalf("final deleted %d, error %v", deleted, err)
	}
	got, err = store.SumScores(ScoreQuery{Email: "alice", Profile: "p", Since: base, Through: base.Add(time.Nanosecond)})
	if err != nil || got != 0 {
		t.Fatalf("empty score %d, error %v", got, err)
	}
}

func TestScoreIndexMigrationAndLegacyWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	legacyWrite := func(score int) {
		t.Helper()
		db, err := bbolt.Open(path, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.Update(func(tx *bbolt.Tx) error {
			b, err := tx.CreateBucketIfNotExists(eventsBucket)
			if err != nil {
				return err
			}
			id, err := b.NextSequence()
			if err != nil {
				return err
			}
			data, err := json.Marshal(EventRecord{ID: id, Email: "alice", Profile: "p", Score: score, CreatedAt: time.Unix(1, 0)})
			if err != nil {
				return err
			}
			return b.Put(u64(id), data)
		}); err != nil {
			t.Fatal(err)
		}
	}
	legacyWrite(2)
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	q := ScoreQuery{Email: "alice", Profile: "p", Since: time.Unix(1, 0), Through: time.Unix(1, 0)}
	check := func(want int) {
		t.Helper()
		got, err := store.SumScores(q)
		if err != nil || got != want {
			t.Fatalf("score %d, error %v; want %d", got, err, want)
		}
	}
	check(2)
	// Reopening a current index preserves its bucket instead of rebuilding it.
	if err := store.update(func(tx *bbolt.Tx) error { return tx.Bucket(scoreIndexBucket).Put([]byte("sentinel"), []byte{1}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err != nil {
		t.Fatal(err)
	}
	if err := store.view(func(tx *bbolt.Tx) error {
		if tx.Bucket(scoreIndexBucket).Get([]byte("sentinel")) == nil {
			return fmt.Errorf("index rebuilt on reopen")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	legacyWrite(3)
	check(5)
	legacyWrite(4)
	if _, err := store.RecordEvent(EventRecord{Email: "alice", Profile: "p", Score: 1, CreatedAt: time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
	check(10)
}

func BenchmarkSumScoresHistory(b *testing.B) {
	for _, size := range []int{1000, 10000, 50000} {
		b.Run(fmt.Sprintf("history_%d", size), func(b *testing.B) {
			store, err := Open(filepath.Join(b.TempDir(), "state.db"))
			if err != nil {
				b.Fatal(err)
			}
			base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			err = store.update(func(tx *bbolt.Tx) error {
				for i := 0; i < size; i++ {
					bucket := tx.Bucket(eventsBucket)
					id, err := bucket.NextSequence()
					if err != nil {
						return err
					}
					rec := EventRecord{ID: id, Email: fmt.Sprintf("unrelated-%d", i), Profile: "p", Score: 1, CreatedAt: base}
					data, err := json.Marshal(rec)
					if err != nil {
						return err
					}
					if err := bucket.Put(u64(id), data); err != nil {
						return err
					}
					if err := tx.Bucket(scoreIndexBucket).Put(scoreKey(rec), nil); err != nil {
						return err
					}
				}
				bucket := tx.Bucket(eventsBucket)
				id, err := bucket.NextSequence()
				if err != nil {
					return err
				}
				rec := EventRecord{ID: id, Email: "alice", Profile: "p", Score: 7, CreatedAt: base}
				data, err := json.Marshal(rec)
				if err != nil {
					return err
				}
				if err := bucket.Put(u64(id), data); err != nil {
					return err
				}
				if err := tx.Bucket(scoreIndexBucket).Put(scoreKey(rec), nil); err != nil {
					return err
				}
				return markScoreSequence(tx)
			})
			if err != nil {
				b.Fatal(err)
			}
			q := ScoreQuery{Email: "alice", Profile: "p", Since: base, Through: base}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, err := store.SumScores(q)
				if err != nil || got != 7 {
					b.Fatalf("score %d, error %v", got, err)
				}
			}
		})
	}
}

func TestStoreDoesNotHoldDatabaseLockBetweenOperations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	if _, err := first.RecordEvent(EventRecord{
		Kind:      "torrent",
		Email:     "alice",
		SourceIP:  "198.51.100.10",
		CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	events, err := second.RecentEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("len(events) = %d", len(events))
	}
}

func TestDeleteEventsBefore(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, createdAt := range []time.Time{now.Add(-48 * time.Hour), now.Add(-time.Hour)} {
		if _, err := store.RecordEvent(EventRecord{Kind: "torrent", Email: "alice", CreatedAt: createdAt}); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := store.DeleteEventsBefore(now.Add(-24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d", deleted)
	}
	events, err := store.RecentEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].CreatedAt.Before(now.Add(-24*time.Hour)) {
		t.Fatalf("events = %#v", events)
	}
}

func TestIndexRepairsLegacyDeletionWithoutSequenceChange(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rec, err := s.RecordEvent(EventRecord{CreatedAt: now, Email: "demo", Profile: "default", Score: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.update(func(tx *bbolt.Tx) error { return tx.Bucket(eventsBucket).Delete(u64(rec.ID)) }); err != nil {
		t.Fatal(err)
	}
	if score, err := s.SumScores(ScoreQuery{Email: "demo", Profile: "default", Since: now, Through: now}); err != nil || score != 0 {
		t.Fatalf("after deletion: %d %v", score, err)
	}
}
