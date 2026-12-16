package state

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"go.etcd.io/bbolt"
)

var errStaleScoreIndex = errors.New("score index is stale")

func scorePrefix(email, ip, profile string, observed bool) []byte {
	key := make([]byte, 0, len(email)+len(ip)+len(profile)+12)
	if email != "" {
		key = append(key, 1)
		key = appendField(key, email)
	} else {
		key = append(key, 0)
		key = appendField(key, ip)
	}
	key = appendField(key, profile)
	if observed {
		key = append(key, 1)
	} else {
		key = append(key, 0)
	}
	return key
}

func appendField(key []byte, value string) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	key = append(key, length[:]...)
	return append(key, value...)
}

func scoreTime(t time.Time) []byte {
	key := make([]byte, 12)
	binary.BigEndian.PutUint64(key, uint64(t.Unix())^(uint64(1)<<63))
	binary.BigEndian.PutUint32(key[8:], uint32(t.Nanosecond()))
	return key
}

func scoreKey(rec EventRecord) []byte {
	return scoreKeyWithID(rec, u64(rec.ID))
}

func scoreKeyWithID(rec EventRecord, id []byte) []byte {
	key := scorePrefix(rec.Email, rec.SourceIP, rec.Profile, rec.Observed)
	key = append(key, scoreTime(rec.CreatedAt)...)
	return append(key, id...)
}

func scoreIndexCurrent(tx *bbolt.Tx) bool {
	index, meta := tx.Bucket(scoreIndexBucket), tx.Bucket(scoreMetaBucket)
	if index == nil || meta == nil {
		return false
	}
	return bytes.Equal(meta.Get(scoreSequenceKey), u64(tx.Bucket(eventsBucket).Sequence()))
}

func markScoreSequence(tx *bbolt.Tx) error {
	return tx.Bucket(scoreMetaBucket).Put(scoreSequenceKey, u64(tx.Bucket(eventsBucket).Sequence()))
}

func ensureScoreIndex(tx *bbolt.Tx) error {
	if scoreIndexCurrent(tx) {
		return nil
	}
	return rebuildScoreIndex(tx)
}

func rebuildScoreIndex(tx *bbolt.Tx) error {
	if tx.Bucket(scoreIndexBucket) != nil {
		if err := tx.DeleteBucket(scoreIndexBucket); err != nil {
			return err
		}
	}
	index, err := tx.CreateBucket(scoreIndexBucket)
	if err != nil {
		return err
	}
	if _, err := tx.CreateBucketIfNotExists(scoreMetaBucket); err != nil {
		return err
	}
	if err := tx.Bucket(eventsBucket).ForEach(func(id, value []byte) error {
		var rec EventRecord
		if err := json.Unmarshal(value, &rec); err != nil {
			return err
		}
		return index.Put(scoreKeyWithID(rec, id), nil)
	}); err != nil {
		return err
	}
	return markScoreSequence(tx)
}
