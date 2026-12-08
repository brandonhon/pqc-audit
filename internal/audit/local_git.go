package audit

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// kexOpt and identOpt pick options out of an ssh command line in git config.
var kexOpt = regexp.MustCompile(`(?i)KexAlgorithms[= ]+([^ "']+)`)
var identOpt = regexp.MustCompile(`-i\s+([^ "']+)`)

// parseGitConfig reads a git config file into "section.sub.key" -> values,
// with keys lowercased the way git compares them.
//
// Includes are followed where they appear, as git does: include.path
// always, and includeIf "gitdir:..." when repo (the repository folder, ""
// for a global config) is under that folder. home expands "~".
func parseGitConfig(path, repo, home string) map[string][]string {
	out := map[string][]string{}
	if !readGitConfig(path, repo, home, out, 0) {
		return nil
	}
	return out
}

// readGitConfig adds one config file's settings to out; false if it
// couldn't be read.
func readGitConfig(path, repo, home string, out map[string][]string, depth int) bool {
	f, err := openSmall(path, maxConfig)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' {
			hdr := strings.Trim(l, "[]")
			name, sub, ok := strings.Cut(hdr, " ")
			section = strings.ToLower(name)
			if ok {
				section += "." + strings.Trim(strings.TrimSpace(sub), `"`)
			}
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		v = strings.TrimSpace(v)
		if !strings.HasPrefix(v, `"`) { // an unquoted value ends at a comment
			if i := strings.IndexAny(v, "#;"); i >= 0 {
				v = strings.TrimSpace(v[:i])
			}
		}
		key := section + "." + strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(v, `"`)
		if depth < 5 && strings.HasSuffix(key, ".path") && (key == "include.path" || gitDirMatches(section, repo, home)) {
			inc := expandHome(v, home)
			if !filepath.IsAbs(inc) {
				inc = filepath.Join(filepath.Dir(path), inc)
			}
			readGitConfig(inc, repo, home, out, depth+1)
			continue
		}
		out[key] = append(out[key], v)
	}
	return true
}

// gitDirMatches reports whether an `includeIf "gitdir:<dir>"` section
// applies to repo. Only folder prefixes (the usual "gitdir:~/work/") are
// matched; other conditions are not followed.
func gitDirMatches(section, repo, home string) bool {
	cond, ok := strings.CutPrefix(section, "includeif.")
	if !ok || repo == "" {
		return false
	}
	var dir string
	var icase bool
	switch {
	case strings.HasPrefix(cond, "gitdir:"):
		dir = strings.TrimPrefix(cond, "gitdir:")
	case strings.HasPrefix(cond, "gitdir/i:"):
		dir, icase = strings.TrimPrefix(cond, "gitdir/i:"), true
	default:
		return false
	}
	// git writes these paths with "/" on Windows too.
	dir = filepath.ToSlash(expandHome(dir, home))
	gitDir := filepath.ToSlash(filepath.Join(repo, ".git"))
	if icase {
		dir, gitDir = strings.ToLower(dir), strings.ToLower(gitDir)
	}
	if strings.HasSuffix(dir, "/") {
		return strings.HasPrefix(gitDir+"/", dir)
	}
	return gitDir == path.Clean(dir)
}

// sshHostFromURL returns the SSH host (or ssh config alias) of a git
// remote, with ":port" when the URL names one.
func sshHostFromURL(u string) string {
	switch {
	case strings.HasPrefix(u, "ssh://"), strings.HasPrefix(u, "git+ssh://"), strings.HasPrefix(u, "ssh+git://"):
		h := u[strings.Index(u, "://")+3:]
		h, _, _ = strings.Cut(h, "/")
		if i := strings.LastIndex(h, "@"); i >= 0 {
			h = h[i+1:]
		}
		if host, port, err := net.SplitHostPort(h); err == nil {
			if port == "" || port == "22" {
				return host
			}
			return net.JoinHostPort(host, port)
		}
		return strings.Trim(h, "[]")
	case strings.Contains(u, "://"):
		return "" // https, file, ...
	}
	// scp-like: [user@]host:path or [user@][v6addr]:path, but not a
	// Windows path such as C:\repo.
	rest := u
	if i := strings.Index(rest, "@"); i >= 0 && i < strings.IndexAny(rest+":", ":[") {
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") {
		if end := strings.Index(rest, "]:"); end > 0 {
			return rest[1:end]
		}
		return ""
	}
	h, _, ok := strings.Cut(rest, ":")
	if !ok || strings.ContainsAny(h, `/\`) || len(h) <= 1 {
		return ""
	}
	return h
}

// checkKexOption rates a KexAlgorithms value given as an ssh option. A
// +, - or ^ list changes the client's defaults rather than replacing them:
// a removal allows nothing new, and an addition is checked on its own.
func checkKexOption(r *Reporter, s algScope, v string) {
	switch v[0] {
	case '-':
		return
	case '+', '^':
		s.partial = true
		v = v[1:]
	}
	checkKex(r, s, v)
}

// checkGitConfig checks one git config: SSH options in core.sshCommand, the
// SSH signing key, and remotes (collected for the git servers check).
//
// For a repository, global is the global config it inherits: signing is
// judged on both together, since the key and its format can be set in
// different files.
func (e *sysEnv) checkGitConfig(r *Reporter, path, label string, cfg, global map[string][]string) {
	sshDir := filepath.Join(e.home, ".ssh") + string(filepath.Separator)
	if sc := last(cfg["core.sshcommand"]); sc != "" {
		if m := kexOpt.FindStringSubmatch(sc); m != nil {
			checkKexOption(r, algScope{who: "git", where: label + " (core.sshCommand)", ordered: true, recKex: e.recKex,
				howTo: "Remove the -o KexAlgorithms=... option from core.sshCommand so git uses the ssh client defaults, or set:"}, m[1])
		}
		if m := identOpt.FindStringSubmatch(sc); m != nil {
			idf := expandHome(m[1], e.home)
			if !strings.HasPrefix(idf, sshDir) { // keys in ~/.ssh are covered by the SSH keys check
				if _, err := os.Stat(idf + ".pub"); err == nil {
					e.checkKeyFile(r, "user", idf+".pub")
				}
			}
		}
	}
	format, key := last(cfg["gpg.format"]), last(cfg["user.signingkey"])
	if global != nil && (format != "" || key != "") { // only what this repository changes
		format, key = cmp.Or(format, last(global["gpg.format"])), cmp.Or(key, last(global["user.signingkey"]))
	}
	if strings.EqualFold(format, "ssh") {
		e.checkSigningKey(r, label, key, sshDir)
	}
	for k, urls := range cfg {
		if !strings.HasPrefix(k, "remote.") || !strings.HasSuffix(k, ".url") && !strings.HasSuffix(k, ".pushurl") {
			continue
		}
		for _, u := range urls {
			if h := sshHostFromURL(u); h != "" && !slices.Contains(e.gitHosts[h], path) {
				e.gitHosts[h] = append(e.gitHosts[h], path)
			}
		}
	}
}

func last(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

// checkSigningKey rates user.signingkey when commits are signed with SSH.
// Keys in ~/.ssh are rated by the SSH keys check, so only weak ones are
// repeated here.
func (e *sysEnv) checkSigningKey(r *Reporter, label, sk, sshDir string) {
	switch {
	case sk == "":
	case strings.HasPrefix(sk, "ssh-") || strings.HasPrefix(sk, "ecdsa-") || strings.HasPrefix(sk, "sk-"):
		sk = "key::" + sk // git also accepts the key itself, without "key::"
		fallthrough
	case strings.HasPrefix(sk, "key::"):
		if k, _, err := ParseKeyLine(strings.TrimPrefix(sk, "key::")); err == nil {
			e.reportKey(r, "signing", label+" (user.signingkey, inline "+k.String()+" key)", k)
		}
	default:
		p := expandHome(sk, e.home)
		if _, err := os.Stat(p + ".pub"); err == nil {
			p += ".pub"
		}
		b, err := readSmall(p, maxConfig)
		if err != nil {
			r.Review("Git signing key file is missing", label+" (user.signingkey = "+sk+")",
				"Point user.signingkey at an existing key, or remove the setting.")
			return
		}
		k, _, err := ParseKeyLine(string(b))
		if err != nil {
			k, err = ParsePrivateKey(b) // a private key with no .pub next to it
		}
		if err != nil {
			r.Review("Could not read the git signing key", label+" (user.signingkey = "+sk+": "+err.Error()+")",
				"Write its public half next to it so it can be checked: ssh-keygen -y -f "+p+" > "+p+".pub")
			return
		}
		if strings.HasPrefix(p, sshDir) && k.Rate() != Fix {
			if !e.seenKeys["note:"+p] {
				e.seenKeys["note:"+p] = true
				r.Note("Git signing key " + p + " (" + k.String() + ") is rated under SSH keys.")
			}
		} else {
			e.reportKey(r, "signing", keyWhere(p, k, "")+", git signing key", k)
		}
	}
}

// Directories never worth descending into when looking for repositories.
var skipRepoDirs = map[string]bool{
	"node_modules": true, "vendor": true, "Library": true, "AppData": true, "snap": true,
	"target": true, "dist": true, "build": true, "__pycache__": true, "venv": true, ".venv": true,
}

// findRepos returns the .git/config of each repository under root.
func findRepos(ctx context.Context, root string, maxDepth, limit int, budget time.Duration) ([]string, bool) {
	deadline := time.Now().Add(budget)
	base := strings.Count(filepath.Clean(root), string(filepath.Separator))
	var repos []string
	cut := false
	_ = filepath.WalkDir(walkRoot(root), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) || len(repos) >= limit {
			cut = true
			return filepath.SkipAll
		}
		name := d.Name()
		if filepath.Clean(p) != filepath.Clean(root) && (strings.HasPrefix(name, ".") || skipRepoDirs[name]) {
			return filepath.SkipDir
		}
		if fi, err := os.Stat(filepath.Join(p, ".git", "config")); err == nil && fi.Mode().IsRegular() {
			repos = append(repos, filepath.Join(p, ".git", "config"))
			return filepath.SkipDir
		}
		if strings.Count(p, string(filepath.Separator))-base >= maxDepth {
			return filepath.SkipDir
		}
		return nil
	})
	return repos, cut
}

// checkGit is the "Git repositories and signing" check: global config,
// GIT_SSH_COMMAND and every repository found under the home folder.
func (e *sysEnv) checkGit(ctx context.Context, r *Reporter) {
	if e.git == "" {
		r.Note(notFound("Git", "git"))
		return
	}
	files := []string{
		filepath.Join(e.home, ".gitconfig"),
		filepath.Join(e.home, ".config", "git", "config"),
	}
	if runtime.GOOS != "windows" {
		files = append(files, "/etc/gitconfig")
	}
	global := map[string][]string{}
	for _, gc := range files {
		if cfg := parseGitConfig(gc, "", e.home); cfg != nil {
			e.checkGitConfig(r, gc, gc, cfg, nil)
			for k, v := range cfg {
				global[k] = append(global[k], v...)
			}
		}
	}
	if v := os.Getenv("GIT_SSH_COMMAND"); v != "" {
		if m := kexOpt.FindStringSubmatch(v); m != nil {
			checkKexOption(r, algScope{who: "git", where: "GIT_SSH_COMMAND environment variable", ordered: true, recKex: e.recKex,
				howTo: "Remove the KexAlgorithms option from GIT_SSH_COMMAND, or set:"}, m[1])
		}
	}

	repos, cut := findRepos(ctx, e.home, 6, 3000, 8*time.Second)
	for _, gc := range repos {
		repo := filepath.Dir(filepath.Dir(gc))
		e.gitRepos = append(e.gitRepos, repo)
		e.checkGitConfig(r, gc, repo, parseGitConfig(gc, repo, e.home), global)
	}
	msg := fmt.Sprintf("Checked %d git repositories under %s.", len(repos), e.home)
	if cut {
		msg += " The search stopped early, so some may have been missed."
	}
	r.Note(msg)
	if len(e.gitHosts) > 0 && !e.opts.GitRemotes {
		r.Note(fmt.Sprintf("Your repositories push to %d SSH servers. Turn on \"Also check git servers\" to test their key exchange.", len(e.gitHosts)))
	}
	r.Note("Git commit signing over OpenPGP is covered by the GPG check.")
}

// checkGitRemotes connects to each SSH server that git remotes point at and
// reads its key exchange offer. No login is attempted.
func (e *sysEnv) checkGitRemotes(ctx context.Context, r *Reporter) {
	if len(e.gitHosts) == 0 {
		r.Note("No git remotes use SSH.")
		return
	}
	aliases := make([]string, 0, len(e.gitHosts))
	for h := range e.gitHosts {
		aliases = append(aliases, h)
	}
	sort.Strings(aliases)
	if len(aliases) > 40 {
		r.Note(fmt.Sprintf("Checked the first 40 of %d servers.", len(aliases)))
		aliases = aliases[:40]
	}

	type result struct {
		alias, addr string
		ki          *kexInit
		err         error
	}
	results := make([]result, len(aliases))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, alias := range aliases {
		// Resolve ssh config aliases (Host gitlab -> HostName/Port). A port
		// written in the remote's URL wins over the config's.
		name, port := alias, ""
		if h, p, err := net.SplitHostPort(alias); err == nil {
			name, port = h, p
		}
		host := name
		if e.ssh != "" {
			if g := e.sshG(ctx, name); g != nil {
				host = first(g, "hostname")
				if port == "" {
					port = first(g, "port")
				}
			}
		}
		if port == "" {
			port = "22"
		}
		results[i] = result{alias: alias, addr: net.JoinHostPort(host, port)}
		wg.Add(1)
		go func(res *result) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			res.ki, res.err = readKexInit(cctx, res.addr)
		}(&results[i])
	}
	wg.Wait()

	for _, res := range results {
		repos := e.gitHosts[res.alias]
		where := res.addr
		if h, _, _ := net.SplitHostPort(res.addr); res.alias != h && res.alias != res.addr {
			where = res.alias + " (" + res.addr + ")"
		}
		where += fmt.Sprintf(", used by %d %s", len(repos), plural(len(repos), "repository", "repositories"))
		if res.err != nil {
			r.Note("Could not reach " + where + ": " + res.err.Error())
			continue
		}
		r.Asset(Asset{Kind: "protocol", Protocol: "ssh", Location: res.addr, Versions: []string{res.ki.banner}, KeyExchange: res.ki.kex, Ciphers: res.ki.ciphers})
		checkKex(r, algScope{who: "git server", where: where,
			howTo: "For a hosted service, ask the vendor about post-quantum SSH. For your own server, upgrade OpenSSH to 9.9+ and set in sshd_config:"},
			strings.Join(res.ki.kex, ","))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
