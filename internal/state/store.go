package state

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"go.etcd.io/bbolt"
)

var (
	eventsBucket     = []byte("events")
	bansBucket       = []byte("bans")
	scoreIndexBucket = []byte("score_index_v1")
	scoreMetaBucket  = []byte("score_index_meta_v1")
	scoreSequenceKey = []byte("events_sequence")
)

type Store struct {
	path string
}

type EventRecord struct {
	ID        uint64    `json:"id"`
	Kind      string    `json:"kind"`
	Score     int       `json:"score,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Email     string    `json:"email"`
	SourceIP  string    `json:"source_ip"`
	Target    string    `json:"target"`
	Inbound   string    `json:"inbound"`
	Outbound  string    `json:"outbound"`
	CreatedAt time.Time `json:"created_at"`
	Observed  bool      `json:"observed,omitempty"`
	Raw       string    `json:"raw"`
}

type BanRecord struct {
	Backend   string    `json:"backend,omitempty"`
	Chain     string    `json:"chain,omitempty"`
	Pending   bool      `json:"pending,omitempty"`
	Inbound   string    `json:"inbound,omitempty"`
	Kind      string    `json:"kind,omitempty"`
	IP        string    `json:"ip"`
	Email     string    `json:"email"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("state path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	s := &Store{path: path}
	if err := s.init(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return nil
}

func (s *Store) init() error {
	return s.update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(eventsBucket); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bansBucket); err != nil {
			return err
		}
		return ensureScoreIndex(tx)
	})
}

func (s *Store) RecordEvent(rec EventRecord) (EventRecord, error) {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}
	err := s.update(func(tx *bbolt.Tx) error {
		if err := ensureScoreIndex(tx); err != nil {
			return err
		}
		b := tx.Bucket(eventsBucket)
		id, err := b.NextSequence()
		if err != nil {
			return err
		}
		rec.ID = id
		data, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put(u64(id), data); err != nil {
			return err
		}
		if err := tx.Bucket(scoreIndexBucket).Put(scoreKey(rec), nil); err != nil {
			return err
		}
		return markScoreSequence(tx)
	})
	return rec, err
}

func (s *Store) CountEvents(email string, kind string, since time.Time) (int, error) {
	count := 0
	err := s.view(func(tx *bbolt.Tx) error {
		return tx.Bucket(eventsBucket).ForEach(func(_, v []byte) error {
			var rec EventRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.Email == email && rec.Kind == kind && !rec.CreatedAt.Before(since) {
				count++
			}
			return nil
		})
	})
	return count, err
}

type ScoreQuery struct {
	Email, SourceIP, Profile, Kind string
	Since, Through                 time.Time
	Observed                       bool
}

func (s *Store) SumScores(q ScoreQuery) (int, error) {
	total := 0
	query := func(tx *bbolt.Tx) error {
		if !scoreIndexCurrent(tx) {
			return errStaleScoreIndex
		}
		prefix := scorePrefix(q.Email, q.SourceIP, q.Profile, q.Observed)
		start := append(append([]byte(nil), prefix...), scoreTime(q.Since)...)
		end := scoreTime(q.Through)
		cursor := tx.Bucket(scoreIndexBucket).Cursor()
		for key, _ := cursor.Seek(start); bytes.HasPrefix(key, prefix); key, _ = cursor.Next() {
			if len(key) != len(prefix)+20 {
				return errStaleScoreIndex
			}
			if bytes.Compare(key[len(prefix):len(prefix)+12], end) > 0 {
				break
			}
			v := tx.Bucket(eventsBucket).Get(key[len(key)-8:])
			if v == nil {
				return errStaleScoreIndex
			}
			var rec EventRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if q.Kind == "" || rec.Kind == q.Kind {
				total += rec.Score
			}
		}
		return nil
	}
	err := s.view(query)
	if errors.Is(err, errStaleScoreIndex) {
		if err = s.update(rebuildScoreIndex); err == nil {
			total = 0
			err = s.view(query)
		}
	}
	return total, err
}

func (s *Store) RecentEvents(limit int) ([]EventRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	events := make([]EventRecord, 0, limit)
	err := s.view(func(tx *bbolt.Tx) error {
		c := tx.Bucket(eventsBucket).Cursor()
		for k, v := c.Last(); k != nil && len(events) < limit; k, v = c.Prev() {
			var rec EventRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			events = append(events, rec)
		}
		return nil
	})
	return events, err
}

func (s *Store) DeleteEventsBefore(cutoff time.Time) (int, error) {
	if cutoff.IsZero() {
		return 0, errors.New("event retention cutoff is required")
	}
	deleted := 0
	err := s.update(func(tx *bbolt.Tx) error {
		if err := ensureScoreIndex(tx); err != nil {
			return err
		}
		bucket := tx.Bucket(eventsBucket)
		cursor := bucket.Cursor()
		for key, value := cursor.Last(); key != nil; key, value = cursor.Prev() {
			var rec EventRecord
			if err := json.Unmarshal(value, &rec); err != nil {
				return err
			}
			if !rec.CreatedAt.Before(cutoff) {
				continue
			}
			if err := tx.Bucket(scoreIndexBucket).Delete(scoreKeyWithID(rec, key)); err != nil {
				return err
			}
			if err := cursor.Delete(); err != nil {
				return err
			}
			deleted++
		}
		return markScoreSequence(tx)
	})
	return deleted, err
}

func (s *Store) UpsertBan(rec BanRecord) error {
	if net.ParseIP(rec.IP) == nil {
		return fmt.Errorf("invalid ip: %s", rec.IP)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bansBucket).Put([]byte(rec.IP), data)
	})
}

func (s *Store) RemoveBan(ip string) error {
	return s.update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bansBucket).Delete([]byte(ip))
	})
}

func (s *Store) AllBans() ([]BanRecord, error) {
	return s.listBans(func(BanRecord) bool { return true })
}

func (s *Store) ListBans(now time.Time) ([]BanRecord, error) {
	if now.IsZero() {
		now = time.Now()
	}
	return s.listBans(func(r BanRecord) bool { return r.ExpiresAt.IsZero() || r.ExpiresAt.After(now) })
}

func (s *Store) ExpiredBans(now time.Time) ([]BanRecord, error) {
	if now.IsZero() {
		now = time.Now()
	}
	return s.listBans(func(r BanRecord) bool { return !r.ExpiresAt.IsZero() && !r.ExpiresAt.After(now) })
}

func (s *Store) listBans(include func(BanRecord) bool) ([]BanRecord, error) {
	var bans []BanRecord
	err := s.view(func(tx *bbolt.Tx) error {
		return tx.Bucket(bansBucket).ForEach(func(_, v []byte) error {
			var rec BanRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if include(rec) {
				bans = append(bans, rec)
			}
			return nil
		})
	})
	return bans, err
}

func (s *Store) view(fn func(*bbolt.Tx) error) error {
	db, err := s.open()
	if err != nil {
		return err
	}
	defer db.Close()
	return db.View(fn)
}

func (s *Store) update(fn func(*bbolt.Tx) error) error {
	db, err := s.open()
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Update(fn)
}

func (s *Store) open() (*bbolt.DB, error) {
	if s == nil || s.path == "" {
		return nil, errors.New("state path is required")
	}
	return bbolt.Open(s.path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
}

func u64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}
