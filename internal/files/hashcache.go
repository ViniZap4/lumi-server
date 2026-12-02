package files

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// hashCache remembers each file's sha256 by (path, size, mtime, inode)
// so GET and list do not re-hash unchanged files. Bounded: when full an
// arbitrary entry is evicted. A file edited behind the server's back
// changes mtime or size and is re-hashed.
type hashCache struct {
	mu   sync.Mutex
	max  int
	data map[string]hashEntry
}

type hashEntry struct {
	size  int64
	mtime time.Time
	ino   uint64
	sum   string
}

func newHashCache(max int) *hashCache {
	return &hashCache{max: max, data: make(map[string]hashEntry)}
}

func keyOf(fi os.FileInfo) (int64, time.Time, uint64) {
	return fi.Size(), fi.ModTime(), inode(fi)
}

func (c *hashCache) get(abs string, fi os.FileInfo) (string, bool) {
	size, mtime, ino := keyOf(fi)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[abs]
	if !ok || e.size != size || !e.mtime.Equal(mtime) || e.ino != ino {
		return "", false
	}
	return e.sum, true
}

func (c *hashCache) put(abs string, fi os.FileInfo, sum string) {
	size, mtime, ino := keyOf(fi)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.data[abs]; !ok && len(c.data) >= c.max {
		for k := range c.data {
			delete(c.data, k)
			break
		}
	}
	c.data[abs] = hashEntry{size: size, mtime: mtime, ino: ino, sum: sum}
}

func (c *hashCache) drop(abs string) {
	c.mu.Lock()
	delete(c.data, abs)
	c.mu.Unlock()
}

// sum hashes r (an open handle on abs whose stat is fi) unless cached.
func (c *hashCache) sum(abs string, fi os.FileInfo, r io.Reader) (string, error) {
	if s, ok := c.get(abs, fi); ok {
		return s, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("files: hash: %w", err)
	}
	s := hex.EncodeToString(h.Sum(nil))
	c.put(abs, fi, s)
	return s, nil
}

// sumPath is sum for a path that is not open yet.
func (c *hashCache) sumPath(abs string, fi os.FileInfo) (string, error) {
	if s, ok := c.get(abs, fi); ok {
		return s, nil
	}
	f, err := os.Open(abs)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return c.sum(abs, fi, f)
}
