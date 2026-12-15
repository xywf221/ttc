package server

import (
	"container/heap"
	"crypto/sha256"
	"sync"
	"time"
)

type replayEntry struct {
	hash [sha256.Size]byte
	exp  time.Time
}

type replayExpiries []replayEntry

func (h replayExpiries) Len() int           { return len(h) }
func (h replayExpiries) Less(i, j int) bool { return h[i].exp.Before(h[j].exp) }
func (h replayExpiries) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *replayExpiries) Push(v any)        { *h = append(*h, v.(replayEntry)) }
func (h *replayExpiries) Pop() any {
	old := *h
	last := old[len(old)-1]
	old[len(old)-1] = replayEntry{}
	*h = old[:len(old)-1]
	return last
}

type replayStatus uint8

const (
	replayFresh replayStatus = iota
	replayDuplicate
	replayCapacity
	replayExpired
)

const defaultReplayCacheSize = 65536

// replayCache retains authenticated tokens through the end of their validity.
// It fails closed at capacity instead of evicting still-valid entries. Expiry
// order can differ from insertion order because peers' clocks can differ.
type replayCache struct {
	mu      sync.Mutex
	size    int
	expires replayExpiries
	items   map[[sha256.Size]byte]struct{}
	now     func() time.Time
}

func newReplayCache(size int) *replayCache {
	if size <= 0 {
		size = defaultReplayCacheSize
	}
	return &replayCache{
		size:  size,
		items: make(map[[sha256.Size]byte]struct{}),
		now:   time.Now,
	}
}

// seen records blob until validUntil. Callers must only pass authenticated,
// timestamp-valid setup blocks.
func (r *replayCache) seen(blob []byte, validUntil time.Time) replayStatus {
	h := sha256.Sum256(blob)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for len(r.expires) > 0 && !now.Before(r.expires[0].exp) {
		entry := heap.Pop(&r.expires).(replayEntry)
		delete(r.items, entry.hash)
	}
	if _, ok := r.items[h]; ok {
		return replayDuplicate
	}
	if !validUntil.After(now) {
		return replayExpired
	}
	if len(r.items) >= r.size {
		return replayCapacity
	}
	r.items[h] = struct{}{}
	heap.Push(&r.expires, replayEntry{hash: h, exp: validUntil})
	return replayFresh
}
