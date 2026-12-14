package client

import (
	"testing"
	"time"
)

func TestSniffCacheLRU(t *testing.T) {
	c := newSniffCache(2, time.Minute)
	if c == nil {
		t.Fatal("cache not created")
	}
	c.put("a", true)
	c.put("b", false)
	if v, ok := c.get("a"); !ok || !v {
		t.Fatalf("get(a) = %v, %v", v, ok)
	}
	// "b" is the least recently used entry and must be evicted.
	c.put("c", true)
	if _, ok := c.get("b"); ok {
		t.Fatal("b was not evicted")
	}
	if v, ok := c.get("c"); !ok || !v {
		t.Fatalf("get(c) = %v, %v", v, ok)
	}
}

func TestSniffCacheTTL(t *testing.T) {
	c := newSniffCache(4, time.Minute)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	c.put("a", true)

	now = now.Add(30 * time.Second)
	if _, ok := c.get("a"); !ok {
		t.Fatal("fresh entry missing")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := c.get("a"); ok {
		t.Fatal("expired entry returned")
	}
	if len(c.items) != 0 {
		t.Fatalf("expired entry not removed: %d", len(c.items))
	}
}

func TestSniffCacheDisabled(t *testing.T) {
	c := newSniffCache(0, time.Minute)
	if c != nil {
		t.Fatal("cache should be disabled")
	}
	if _, ok := c.get("a"); ok {
		t.Fatal("nil cache returned a hit")
	}
	c.put("a", true)
	c.del("a")
}

func TestCacheKey(t *testing.T) {
	if got := cacheKey("Example.COM.", 443); got != "example.com:443" {
		t.Fatalf("key = %q", got)
	}
	if got := cacheKey("::1", 8443); got != "[::1]:8443" {
		t.Fatalf("key = %q", got)
	}
}

func BenchmarkSniffCacheHit(b *testing.B) {
	c := newSniffCache(1024, time.Minute)
	c.put("example.com:443", true)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = c.get("example.com:443")
	}
}
