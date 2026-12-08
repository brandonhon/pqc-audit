//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"syscall"
)

// openNoBlock opens path for reading without blocking on a FIFO or device,
// which a user can put where a config file is expected.
func openNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// trustedProgram reports whether only root can change the program at
// path: the file and every folder above it are owned by root and not
// writable by group or others. Symlinks are checked on both sides.
func trustedProgram(path string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	return rootOnly(real) && rootOnly(filepath.Dir(path))
}

// rootOnly checks p and every folder above it.
func rootOnly(p string) bool {
	p = filepath.Clean(p)
	for {
		fi, err := os.Stat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		parent := filepath.Dir(p)
		if parent == p {
			return true
		}
		p = parent
	}
}
