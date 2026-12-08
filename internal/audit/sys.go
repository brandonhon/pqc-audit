package audit

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// LocalOptions are the choices the person makes for a local audit.
type LocalOptions struct {
	GitRemotes bool // also connect to the SSH servers git remotes point at
	SelfPort   int  // this program's own port, skipped when probing local services
}

// userHome is a user and their home folder.
type userHome struct{ name, home string }

// sysEnv is what the local checks need to know about this machine.
type sysEnv struct {
	opts       LocalOptions
	admin      bool
	user, home string     // the person running the audit (SUDO_USER under sudo)
	users      []userHome // every user when admin, else just the person running it
	sshConfDir string     // /etc/ssh, or %PROGRAMDATA%\ssh on Windows

	authKeysFiles []string            // AuthorizedKeysFile patterns from sshd
	keyUses       map[string][]string // private key path -> "Host x" entries that use it
	extraKeys     []string            // IdentityFile keys outside ~/.ssh
	seenKeys      map[string]bool     // fingerprints already rated
	gitHosts      map[string][]string // ssh host alias from git remotes -> repos
	gitRepos      []string            // repository folders found under the home folder

	ssh, sshd, keygen, git, openssl, gpg string
	recKex                               string // recommended KexAlgorithms this ssh supports
	mldsaKeys                            bool   // this ssh supports a post-quantum key type
}

// winOpenSSH is Windows' bundled OpenSSH program name, or "" elsewhere.
func winOpenSSH(name string) string {
	root := os.Getenv("SystemRoot")
	if runtime.GOOS != "windows" || root == "" {
		return ""
	}
	return filepath.Join(root, "System32", "OpenSSH", name)
}

// elevated is whether this process runs as root or administrator.
var elevated = sync.OnceValue(IsAdmin)

// skipped holds programs lookPath found but would not use: running as
// administrator, it only runs programs that only administrators can
// change (see trustedProgram). Keyed by base name.
var skipped sync.Map

// lookPath returns the first program found: absolute paths as given, bare
// names on PATH. Relative paths are never used, so nothing is run from the
// current directory.
func lookPath(names ...string) string {
	for _, n := range names {
		if n == "" || (!filepath.IsAbs(n) && strings.ContainsAny(n, `/\`)) {
			continue
		}
		if filepath.IsAbs(n) {
			if _, err := os.Stat(n); err == nil && usable(n, n) {
				return n
			}
			continue
		}
		// Walk PATH ourselves, so an unsafe copy early on PATH doesn't
		// hide a safe one later.
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			if dir == "" || !filepath.IsAbs(dir) {
				continue
			}
			if p, err := exec.LookPath(filepath.Join(dir, n)); err == nil && usable(n, p) {
				return p
			}
		}
	}
	return ""
}

// usable reports whether the program found for name at p may be run, and
// records it in skipped if not.
func usable(name, p string) bool {
	if elevated() && !trustedProgram(p) {
		skipped.LoadOrStore(filepath.Base(name), p)
		return false
	}
	return true
}

// notFound explains why lookPath found none of names.
func notFound(what string, names ...string) string {
	for _, n := range names {
		if p, ok := skipped.Load(filepath.Base(n)); ok {
			return fmt.Sprintf("%s was not checked: %s is in a folder that non-administrators can change, so running it as administrator would be unsafe.", what, p)
		}
	}
	return what + " is not installed."
}

// run runs a program (never through a shell) from the root folder, so
// nothing in the current folder can be loaded, and returns its combined
// output. Bare names go through lookPath.
func run(ctx context.Context, name string, args ...string) (string, error) {
	if !filepath.IsAbs(name) {
		p := lookPath(name)
		if p == "" {
			return "", errors.New(notFound(name))
		}
		name = p
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = filepath.VolumeName(os.TempDir()) + string(filepath.Separator)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// IsAdmin reports whether the audit can read root-only files.
func IsAdmin() bool {
	if runtime.GOOS == "windows" {
		// "net session" only succeeds in an elevated process.
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return exec.Command(filepath.Join(root, "System32", "net.exe"), "session").Run() == nil
	}
	return os.Geteuid() == 0
}

// newSysEnv gathers what the local checks need: who is running the audit
// (the real user under sudo), which tools exist, and what ssh supports.
func newSysEnv(ctx context.Context, opts LocalOptions) *sysEnv {
	e := &sysEnv{opts: opts, admin: IsAdmin(), sshConfDir: "/etc/ssh",
		keyUses: map[string][]string{}, seenKeys: map[string]bool{}, gitHosts: map[string][]string{}}
	if u, err := user.Current(); err == nil {
		e.user, e.home = u.Username, u.HomeDir
	}
	if su := os.Getenv("SUDO_USER"); su != "" && e.admin && runtime.GOOS != "windows" {
		if u, err := user.Lookup(su); err == nil {
			e.user, e.home = u.Username, u.HomeDir
		}
	}
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		e.sshConfDir = filepath.Join(pd, "ssh")
	}
	e.users = []userHome{{e.user, e.home}}
	if e.admin {
		e.users = allUsers(e.user, e.home)
	}

	e.ssh = lookPath("ssh", winOpenSSH("ssh.exe"))
	e.sshd = lookPath("sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd", winOpenSSH("sshd.exe"))
	e.keygen = lookPath("ssh-keygen", winOpenSSH("ssh-keygen.exe"))
	e.git = lookPath("git")
	e.openssl = lookPath("openssl")
	e.gpg = lookPath("gpg", "gpg2")

	if e.ssh != "" {
		kex, _ := run(ctx, e.ssh, "-Q", "kex")
		have := map[string]bool{}
		for _, l := range strings.Fields(kex) {
			have[l] = true
		}
		var rec []string
		for _, a := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"} {
			if have[a] {
				rec = append(rec, a)
			}
		}
		if len(rec) > 0 && isPQKex(rec[0]) {
			e.recKex = strings.Join(rec, ",")
		}
		keys, _ := run(ctx, e.ssh, "-Q", "key")
		e.mldsaKeys = strings.Contains(keys, "mldsa")
	}
	return e
}

// allUsers lists every user with a home folder, the current one first.
func allUsers(selfName, selfHome string) []userHome {
	seen := map[string]bool{}
	var users []userHome
	add := func(name, h string) {
		if h == "" || h == "/" || seen[h] {
			return
		}
		if fi, err := os.Stat(h); err != nil || !fi.IsDir() {
			return
		}
		seen[h] = true
		users = append(users, userHome{name, h})
	}
	add(selfName, selfHome)
	switch runtime.GOOS {
	case "windows":
		root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
		ents, _ := os.ReadDir(root)
		for _, d := range ents {
			if n := d.Name(); d.IsDir() && n != "Public" && !strings.HasPrefix(n, "Default") && n != "All Users" {
				add(n, filepath.Join(root, n))
			}
		}
	case "darwin":
		ents, _ := os.ReadDir("/Users")
		for _, d := range ents {
			if d.IsDir() && d.Name() != "Shared" && !strings.HasPrefix(d.Name(), ".") {
				add(d.Name(), filepath.Join("/Users", d.Name()))
			}
		}
		add("root", "/var/root")
	default:
		f, err := os.Open("/etc/passwd")
		if err != nil {
			return users
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) >= 6 && strings.HasPrefix(p[5], "/") {
				add(p[0], p[5])
			}
		}
		// Directory-service (LDAP, SSSD, AD) users are not in /etc/passwd,
		// but their homes usually are under /home.
		ents, _ := os.ReadDir("/home")
		for _, d := range ents {
			if d.IsDir() {
				add(d.Name(), filepath.Join("/home", d.Name()))
			}
		}
	}
	return users
}

// expandHome turns ~/x into a path under home.
func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:])
	}
	return p
}

// readSmall reads a regular file up to limit bytes; larger files are skipped.
func readSmall(path string, limit int64) ([]byte, error) {
	f, err := openSmall(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// openSmall opens a regular file of at most limit bytes. Files under other
// users' homes may be FIFOs, devices, huge or swapped for a symlink between
// checks: the open never blocks, the opened file itself is checked, and
// reading stops at limit.
func openSmall(path string, limit int64) (io.ReadCloser, error) {
	f, err := openNoBlock(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, limit), f}, nil
}

// maxConfig is the most read of any config or key file.
const maxConfig = 4 << 20

// walkRoot is root as WalkDir should be given it: a folder gets a trailing
// separator, so a root that is a symlink to a folder (a symlinked home or
// /etc/nginx) is walked instead of being visited as a link.
func walkRoot(root string) string {
	if fi, err := os.Stat(root); err == nil && fi.IsDir() && !strings.HasSuffix(root, string(filepath.Separator)) {
		return root + string(filepath.Separator)
	}
	return root
}

// walkFiles calls fn for each regular file under root, at most depth
// directories down. root may also be a single file. Unreadable parts are skipped.
func walkFiles(ctx context.Context, root string, depth int, fn func(path string)) {
	base := strings.Count(filepath.Clean(root), string(filepath.Separator))
	_ = filepath.WalkDir(walkRoot(root), func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			if strings.Count(p, string(filepath.Separator))-base >= depth {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
				return nil
			}
		}
		fn(p)
		return nil
	})
}

// permNote says a path exists but couldn't be read, and why that may be.
func (e *sysEnv) permNote(r *Reporter, path string) {
	if e.admin {
		r.Note("Could not read " + path + ".")
	} else {
		r.Note("Could not read " + path + ". Run as administrator to include it.")
	}
}

// HostInfo describes this machine for the UI header.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	User     string `json:"user"`
	Admin    bool   `json:"admin"`
}

// LocalHostInfo describes this machine: name, OS and whether this is an admin run.
func LocalHostInfo() HostInfo {
	h := HostInfo{OS: runtime.GOOS + "/" + runtime.GOARCH, Admin: IsAdmin()}
	h.Hostname, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		h.User = u.Username
	}
	switch runtime.GOOS {
	case "linux":
		if b, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
					h.OS = strings.Trim(v, `"`)
				}
			}
		}
	case "darwin":
		if v, err := run(context.Background(), "sw_vers", "-productVersion"); err == nil {
			h.OS = "macOS " + v
		}
	case "windows":
		h.OS = "Windows (" + runtime.GOARCH + ")"
	}
	return h
}
