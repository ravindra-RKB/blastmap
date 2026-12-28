package source

import "sync"

const maxCache = 64 << 20

// BlobCache keeps file contents by git blob id. Equal ids mean equal content,
// so an entry never goes stale. When it is full, it starts again from empty.
type BlobCache struct {
	mu   sync.Mutex
	data map[string][]byte
	size int
}

func (c *BlobCache) get(sha string) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.data[sha]
	return b, ok
}

func (c *BlobCache) put(sha string, b []byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data == nil || c.size+len(b) > maxCache {
		c.data, c.size = map[string][]byte{}, 0
	}
	c.data[sha] = b
	c.size += len(b)
}
