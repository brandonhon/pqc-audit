package audit

import (
	"os"
	"path/filepath"
	"strings"
)

// openNoBlock opens path for reading. Windows has no FIFOs at file paths.
func openNoBlock(path string) (*os.File, error) {
	return os.Open(path)
}

// trustedProgram reports whether the program at path is in a folder only
// administrators can change: under Windows or Program Files. Programs a
// user installed in their own profile are not run from an elevated audit.
func trustedProgram(path string) bool {
	p := strings.ToLower(filepath.Clean(path))
	for _, env := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if d := os.Getenv(env); d != "" && strings.HasPrefix(p, strings.ToLower(filepath.Clean(d))+`\`) {
			return true
		}
	}
	return false
}
