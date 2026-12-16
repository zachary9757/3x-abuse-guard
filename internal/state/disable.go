package state

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"go.etcd.io/bbolt"
)

var disableBucket = []byte("disable_queue")

const disableLimit = 1024

var ErrDisableQueueFull = errors.New("disable queue is full")

// DisableRecord is a durable, per-account disable request. Failure contains a
// fixed category, never a panel response or transport error.
type DisableRecord struct {
	Scope     string       `json:"scope,omitempty"`
	Event     notify.Event `json:"event"`
	Status    string       `json:"status"`
	Attempts  int          `json:"attempts"`
	Failure   string       `json:"failure,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	NextAt    time.Time    `json:"next_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

func (s *Store) EnqueueDisable(rec DisableRecord) (bool, error) {
	if rec.Event.Email == "" {
		return false, errors.New("disable email is required")
	}
	added := false
	err := s.update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(disableBucket)
		if err != nil {
			return err
		}
		if prev := b.Get([]byte(rec.Event.Email)); prev != nil {
			var prior DisableRecord
			if err := json.Unmarshal(prev, &prior); err != nil {
				return err
			}
			if prior.Status == "pending" {
				return nil
			}
			if prior.Scope == rec.Scope && prior.Status == "succeeded" && prior.ExpiresAt.After(rec.CreatedAt) {
				return nil
			}
			if prior.Scope == rec.Scope && prior.Status == "failed" && !rec.Event.Timestamp.After(prior.Event.Timestamp) {
				return nil
			}
		} else if b.Stats().KeyN >= disableLimit {
			if err := reclaimDisableSlot(b, time.Now()); err != nil {
				return err
			}
		}
		data, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(rec.Event.Email), data); err != nil {
			return err
		}
		added = true
		return nil
	})
	return added, err
}

// Reclaim the oldest terminal record without weakening successful-action
// deduplication or evicting an outstanding request.
func reclaimDisableSlot(b *bbolt.Bucket, now time.Time) error {
	var key []byte
	var oldest time.Time
	err := b.ForEach(func(k, v []byte) error {
		var rec DisableRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return err
		}
		if rec.Status == "pending" || (rec.Status == "succeeded" && rec.ExpiresAt.After(now)) {
			return nil
		}
		if key == nil || rec.UpdatedAt.Before(oldest) {
			key, oldest = k, rec.UpdatedAt
		}
		return nil
	})
	if err != nil {
		return err
	}
	if key == nil {
		return ErrDisableQueueFull
	}
	return b.Delete(key)
}

func (s *Store) SaveDisable(rec DisableRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(disableBucket)
		if err != nil {
			return err
		}
		if b.Get([]byte(rec.Event.Email)) == nil {
			return errors.New("disable request missing")
		}
		return b.Put([]byte(rec.Event.Email), data)
	})
}

// StopObsoleteDisables runs before the daemon starts accepting new events.
// An empty scope means this configuration cannot disable accounts.
func (s *Store) StopObsoleteDisables(scope string) error {
	records, err := s.ListDisables()
	if err != nil {
		return err
	}
	for _, rec := range records {
		if rec.Status == "pending" && (scope == "" || rec.Scope != scope) {
			rec.Status, rec.Failure, rec.UpdatedAt = "stopped", "policy_changed", time.Now()
			if err := s.SaveDisable(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListDisables includes pending and terminal requests for status reporting.
func (s *Store) ListDisables() ([]DisableRecord, error) {
	records := []DisableRecord{}
	err := s.view(func(tx *bbolt.Tx) error {
		b := tx.Bucket(disableBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec DisableRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			records = append(records, rec)
			return nil
		})
	})
	return records, err
}

// PruneDisables removes terminal requests after seven days; pending requests
// remain visible until the worker marks them expired or failed.
func (s *Store) PruneDisables(now time.Time) error {
	return s.update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(disableBucket)
		if b == nil {
			return nil
		}
		return pruneDisables(b, now)
	})
}

func pruneDisables(b *bbolt.Bucket, now time.Time) error {
	c := b.Cursor()
	for k, v := c.Last(); k != nil; k, v = c.Prev() {
		var rec DisableRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return err
		}
		if rec.Status != "pending" && rec.UpdatedAt.Before(now.Add(-7*24*time.Hour)) {
			if err := c.Delete(); err != nil {
				return err
			}
		}
	}
	return nil
}
