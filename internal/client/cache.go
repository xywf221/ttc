package client

import (
	"container/list"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sniffCache remembers whether a destination speaks TLS. Keys are
// "host:port"; the value is refreshed on every hit.
type sniffCache struct {
	mu    sync.Mutex
	size  int
	ttl   time.Duration
	ll    *list.List
	items map[string]*list.Element
	now   func() time.Time // injectable for tests
}

type cacheItem struct {
	key string
	tls bool
	exp time.Time
}

func newSniffCache(size int, ttl time.Duration) *sniffCache {
	if size <= 0 {
		return nil
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &sniffCache{
		size:  size,
		ttl:   ttl,
		ll:    list.New(),
		items: make(map[string]*list.Element, size),
		now:   time.Now,
	}
}

func (c *sniffCache) get(key string) (tls bool, ok bool) {
	if c == nil {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return false, false
	}
	it := el.Value.(*cacheItem)
	if c.now().After(it.exp) {
		c.remove(el)
		return false, false
	}
	c.ll.MoveToFront(el)
	return it.tls, true
}

func (c *sniffCache) put(key string, tls bool) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		it := el.Value.(*cacheItem)
		it.tls = tls
		it.exp = c.now().Add(c.ttl)
		c.ll.MoveToFront(el)
		return
	}
	it := &cacheItem{key: key, tls: tls, exp: c.now().Add(c.ttl)}
	c.items[key] = c.ll.PushFront(it)
	if c.ll.Len() > c.size {
		if back := c.ll.Back(); back != nil {
			c.remove(back)
		}
	}
}

func (c *sniffCache) del(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.remove(el)
	}
}

func (c *sniffCache) remove(el *list.Element) {
	it := el.Value.(*cacheItem)
	c.ll.Remove(el)
	delete(c.items, it.key)
}

func cacheKey(host string, port int) string {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return net.JoinHostPort(h, strconv.Itoa(port))
}
