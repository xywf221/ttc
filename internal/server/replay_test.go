package server

import (
	"testing"
	"time"
)

func TestReplayCacheRejectsDuplicatesAndFailsClosed(t *testing.T) {
	r := newReplayCache(2)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	until := now.Add(time.Minute)

	if got := r.seen([]byte("sealed setup"), until); got != replayFresh {
		t.Fatalf("first seen status = %v, want fresh", got)
	}
	if got := r.seen([]byte("sealed setup"), until); got != replayDuplicate {
		t.Fatalf("duplicate status = %v, want duplicate", got)
	}
	if got := r.seen([]byte("other"), until); got != replayFresh {
		t.Fatalf("second token status = %v, want fresh", got)
	}
	if got := r.seen([]byte("third"), until); got != replayCapacity {
		t.Fatalf("at-capacity status = %v, want capacity", got)
	}
	if got := r.seen([]byte("sealed setup"), until); got != replayDuplicate {
		t.Fatalf("full cache forgot live token: status = %v", got)
	}
}

func TestReplayCacheExpiresAtTokenValidityEnd(t *testing.T) {
	r := newReplayCache(1)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	validUntil := now.Add(10 * time.Minute)
	if got := r.seen([]byte("future-dated token"), validUntil); got != replayFresh {
		t.Fatalf("first seen status = %v, want fresh", got)
	}

	// Capacity remains fail-closed for the full timestamp validity interval.
	now = now.Add(6 * time.Minute)
	if got := r.seen([]byte("future-dated token"), validUntil); got != replayDuplicate {
		t.Fatalf("token replay status = %v, want duplicate", got)
	}
	if got := r.seen([]byte("other"), validUntil); got != replayCapacity {
		t.Fatalf("at-capacity status = %v, want capacity", got)
	}

	now = validUntil
	if got := r.seen([]byte("other"), now.Add(time.Minute)); got != replayFresh {
		t.Fatalf("expired cache status = %v, want fresh", got)
	}
}

func TestReplayCacheRejectsAlreadyExpiredEntry(t *testing.T) {
	r := newReplayCache(4)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	if got := r.seen([]byte("expired"), now); got != replayExpired {
		t.Fatalf("expired token status = %v, want expired", got)
	}
}

func TestReplayCacheExpiresOutOfInsertionOrder(t *testing.T) {
	r := newReplayCache(2)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	late := now.Add(10 * time.Minute)
	early := now.Add(time.Minute)
	if r.seen([]byte("late"), late) != replayFresh || r.seen([]byte("early"), early) != replayFresh {
		t.Fatal("initial tokens rejected")
	}
	now = now.Add(2 * time.Minute)
	if r.seen([]byte("replacement"), late) != replayFresh {
		t.Fatal("expired token did not release capacity")
	}
	if r.seen([]byte("late"), late) != replayDuplicate {
		t.Fatal("unexpired token was forgotten")
	}
}
