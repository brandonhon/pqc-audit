package audit

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// sysEnv is what the local checks need to know about this machine.
type sysEnv struct {
	admin      bool
	user, home string   // the person running the audit (SUDO_USER under sudo)
	homes      []string // every user's home when admin, else just home
	sshConfDir string   // /etc/ssh, or %PROGRAMDATA%\ssh on Windows

	ssh, sshd, keygen, git, openssl, gpg string
	recKex                               string // recommended KexAlgorithms this ssh supports
	mldsaKeys                            bool   // this ssh supports a post-quantum key type
}

func lookPath(names ...string) string {
	for _, n := range names {
		if filepath.IsAbs(n) {
			if _, err := os.Stat(n); err == nil {
				return n
			}
			continue
		}
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// run runs a program (never through a shell) and returns its combined output.
func run(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// IsAdmin reports whether the audit can read root-only files.
func IsAdmin() bool {
	if runtime.GOOS == "windows" {
		// "net session" only succeeds in an elevated process.
		return exec.Command("net", "session").Run() == nil
	}
	return os.Geteuid() == 0
}

func newSysEnv(ctx context.Context) *sysEnv {
	e := &sysEnv{admin: IsAdmin(), sshConfDir: "/etc/ssh"}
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
	e.homes = []string{e.home}
	if e.admin {
		e.homes = allHomes(e.home)
	}

	sys32 := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH")
	e.ssh = lookPath("ssh", filepath.Join(sys32, "ssh.exe"))
	e.sshd = lookPath("sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd", filepath.Join(sys32, "sshd.exe"))
	e.keygen = lookPath("ssh-keygen", filepath.Join(sys32, "ssh-keygen.exe"))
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

func allHomes(self string) []string {
	seen := map[string]bool{}
	var homes []string
	add := func(h string) {
		if h == "" || h == "/" || seen[h] {
			return
		}
		if fi, err := os.Stat(h); err != nil || !fi.IsDir() {
			return
		}
		seen[h] = true
		homes = append(homes, h)
	}
	add(self)
	switch runtime.GOOS {
	case "windows":
		ents, _ := os.ReadDir(filepath.Join(os.Getenv("SystemDrive")+`\`, "Users"))
		for _, d := range ents {
			if n := d.Name(); d.IsDir() && n != "Public" && !strings.HasPrefix(n, "Default") && n != "All Users" {
				add(filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", n))
			}
		}
	case "darwin":
		ents, _ := os.ReadDir("/Users")
		for _, d := range ents {
			if d.IsDir() && d.Name() != "Shared" && !strings.HasPrefix(d.Name(), ".") {
				add(filepath.Join("/Users", d.Name()))
			}
		}
		add("/var/root")
	default:
		f, err := os.Open("/etc/passwd")
		if err != nil {
			return homes
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) >= 6 && strings.HasPrefix(p[5], "/") {
				add(p[5])
			}
		}
	}
	return homes
}

// HostInfo describes this machine for the UI header.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	User     string `json:"user"`
	Admin    bool   `json:"admin"`
}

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
