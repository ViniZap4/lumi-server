package favicons

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Cache lifetimes.
const (
	PositiveTTL = 7 * 24 * time.Hour
	NegativeTTL = 24 * time.Hour
)

// entry is one cached answer: an icon, or "none" (Type == "").
type entry struct {
	Type    string
	Data    []byte
	Expires time.Time
}

// diskCache keeps one file per host, named by sha256(host) so the
// directory never holds a hostname. Format: a header line
// "lumi-favicon/1 <unix expiry> <type|->\n" followed by the bytes.
type diskCache struct {
	dir string
}

const cacheMagic = "lumi-favicon/1"

func newDiskCache(dir string) (*diskCache, error) {
	if dir == "" {
		return nil, errors.New("favicons: empty cache dir")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("favicons: cache dir: %w", err)
	}
	return &diskCache{dir: dir}, nil
}

func (d *diskCache) path(host string) string {
	sum := sha256.Sum256([]byte(host))
	return filepath.Join(d.dir, hex.EncodeToString(sum[:])+".bin")
}

// get returns the entry for host when present and unexpired.
func (d *diskCache) get(host string, now time.Time) (entry, bool) {
	b, err := os.ReadFile(d.path(host))
	if err != nil {
		return entry{}, false
	}
	e, ok := decodeEntry(b)
	if !ok || !now.Before(e.Expires) {
		return entry{}, false
	}
	return e, true
}

func decodeEntry(b []byte) (entry, bool) {
	nl := bytes.IndexByte(b, '\n')
	if nl < 0 {
		return entry{}, false
	}
	f := strings.Fields(string(b[:nl]))
	if len(f) != 3 || f[0] != cacheMagic {
		return entry{}, false
	}
	exp, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return entry{}, false
	}
	e := entry{Expires: time.Unix(exp, 0)}
	if f[2] != "-" {
		e.Type = f[2]
		e.Data = b[nl+1:]
		// Re-sniff: a tampered or truncated file never serves as an image.
		if SniffImage(e.Data) != e.Type {
			return entry{}, false
		}
	}
	return e, true
}

// put writes host's entry atomically (temp file + rename).
func (d *diskCache) put(host string, e entry) error {
	t := e.Type
	if t == "" {
		t = "-"
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %d %s\n", cacheMagic, e.Expires.Unix(), t)
	buf.Write(e.Data)
	tmp, err := os.CreateTemp(d.dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, d.path(host))
}

// prune deletes expired entries and stray temp files; it returns how
// many files it removed.
func (d *diskCache) prune(now time.Time) int {
	n := 0
	_ = filepath.WalkDir(d.dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			if de != nil && de.IsDir() && p != d.dir {
				return filepath.SkipDir
			}
			return nil
		}
		name := de.Name()
		if strings.HasPrefix(name, ".tmp-") {
			if info, err := de.Info(); err == nil && now.Sub(info.ModTime()) > time.Hour {
				if os.Remove(p) == nil {
					n++
				}
			}
			return nil
		}
		if !strings.HasSuffix(name, ".bin") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if e, ok := decodeEntry(b); !ok || !now.Before(e.Expires) {
			if os.Remove(p) == nil {
				n++
			}
		}
		return nil
	})
	return n
}
