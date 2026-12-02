//go:build !unix

package files

import "os"

func inode(os.FileInfo) uint64 { return 0 }
