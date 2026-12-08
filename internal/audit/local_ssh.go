package audit

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// cfgLine is one setting from an OpenSSH config file.
type cfgLine struct {
	file  string
	line  int
	key   string // lowercased keyword
	val   string
	block string // the Match or Host line it is under, "" if global
}

// sshConf is an OpenSSH config file with its Includes expanded in place.
type sshConf struct {
	lines      []cfgLine
	unreadable []string // included files or folders that could not be read
}

// readSSHConf reads an OpenSSH config file, expanding Include directives in
// place. Relative Include paths are resolved against base. The error is
// only for the file itself; unreadable includes are listed in the result.
func readSSHConf(path, base string) (sshConf, error) {
	var c sshConf
	err := c.read(path, base, 0, "")
	return c, err
}

// read adds one file's lines. block is the Match or Host block the file is
// included from: a Match or Host inside the file ends at its end, as in sshd.
func (c *sshConf) read(path, base string, depth int, block string) error {
	f, err := openSmall(path, maxConfig)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		i := strings.IndexAny(l, " \t=")
		if i <= 0 {
			continue
		}
		k, v := strings.ToLower(l[:i]), strings.TrimSpace(strings.TrimLeft(l[i+1:], " \t="))
		if !strings.HasPrefix(v, `"`) {
			if j := strings.Index(v, " #"); j >= 0 { // a trailing comment, as sshd drops it
				v = strings.TrimSpace(v[:j])
			}
		}
		v = strings.Trim(v, `"`)
		switch {
		case k == "include" && depth < 5:
			for _, pat := range strings.Fields(v) {
				switch {
				case strings.HasPrefix(pat, "~/"):
					if home, err := os.UserHomeDir(); err == nil {
						pat = filepath.Join(sshHome(base, home), pat[2:])
					}
				case !filepath.IsAbs(pat):
					pat = filepath.Join(base, pat)
				}
				if _, err := os.ReadDir(filepath.Dir(pat)); errors.Is(err, fs.ErrPermission) {
					c.unreadable = append(c.unreadable, filepath.Dir(pat))
					continue
				}
				matches, _ := filepath.Glob(pat)
				for _, m := range matches {
					if err := c.read(m, base, depth+1, block); err != nil {
						c.unreadable = append(c.unreadable, m)
					}
				}
			}
			continue
		case k == "match" || k == "host":
			block = l
		}
		c.lines = append(c.lines, cfgLine{file: path, line: n, key: k, val: v, block: block})
	}
	return sc.Err()
}

// sshHome is the home folder "~" means in a config read from base: for a
// user's ~/.ssh/config it is that user's home, otherwise the current user's.
func sshHome(base, fallback string) string {
	if filepath.Base(base) == ".ssh" {
		return filepath.Dir(base)
	}
	return fallback
}

// whereSet lists where a keyword is set: "file line N (Keyword)".
func whereSet(lines []cfgLine, keyword string) string {
	var at []string
	for _, l := range lines {
		if l.key == strings.ToLower(keyword) {
			at = append(at, fmt.Sprintf("%s line %d (%s)", l.file, l.line, keyword))
		}
	}
	if len(at) == 0 {
		return "OpenSSH default, " + keyword + " not set"
	}
	return strings.Join(at, ", ")
}

// globalSettings returns each keyword's first value outside Match/Host
// blocks, which is what sshd and ssh use for the global setting.
func globalSettings(lines []cfgLine) map[string][]string {
	m := map[string][]string{}
	for _, l := range lines {
		if l.block != "" {
			continue
		}
		if _, ok := m[l.key]; ok && l.key != "hostkey" {
			continue
		}
		m[l.key] = append(m[l.key], l.val)
	}
	return m
}

// parseDump reads `sshd -T` / `ssh -G` output into keyword -> values.
func parseDump(out string) map[string][]string {
	m := map[string][]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok {
			k = strings.ToLower(k) // OpenSSH 10's sshd -T prints KexAlgorithms, ssh -G kexalgorithms
			m[k] = append(m[k], v)
		}
	}
	return m
}

// first returns a setting's first value: the one OpenSSH uses.
func first(m map[string][]string, k string) string {
	if v := m[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// planKeysTitle groups every quantum-vulnerable but acceptable SSH key.
const planKeysTitle = "Keys that are fine today but not quantum-safe"

// planKeysFix depends on whether this OpenSSH can make post-quantum keys yet.
func (e *sysEnv) planKeysFix() string {
	if e.mldsaKeys {
		return "This OpenSSH supports a hybrid post-quantum key type. Once every server and git host the key is used with accepts it, replace the key:\n" +
			"    ssh-keygen -t mldsa44-ed25519\n" +
			"Until then, keep these on your migration list."
	}
	return "Nothing to do yet: this OpenSSH has no post-quantum key type. Newer OpenSSH releases add a hybrid ML-DSA key\n" +
		"(ssh-keygen -t mldsa44-ed25519). Keep these on your migration list and replace them once you can."
}

// newKeyCmd is the command to make a replacement key.
func (e *sysEnv) newKeyCmd(file string) string {
	s := "ssh-keygen -t ecdsa -b 384 -f " + file
	if e.mldsaKeys {
		s += "\n    # post-quantum alternative, once every server accepts it: ssh-keygen -t mldsa44-ed25519"
	}
	return s
}

// sshdReload is the command that applies a changed sshd_config.
func sshdReload() string {
	if runtime.GOOS == "windows" {
		return "Restart-Service sshd"
	}
	return "sshd -t && systemctl reload sshd"
}

// defaultAuthKeysFiles is sshd's AuthorizedKeysFile default.
var defaultAuthKeysFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// sshPath resolves __PROGRAMDATA__, which Windows' sshd_config uses for
// C:\ProgramData in file paths.
func (e *sysEnv) sshPath(p string) string {
	return strings.ReplaceAll(p, "__PROGRAMDATA__", filepath.Dir(e.sshConfDir))
}

// keyFixText gives the title and fix for a key below the CNSA 1.0 floor.
func (e *sysEnv) keyFixText(ctx string, k KeyInfo) (string, string) {
	switch ctx {
	case "authkeys":
		return "Weak key allowed to log in (authorized_keys)",
			"Ask the key's owner for a new key (ssh-keygen -t ecdsa -b 384), add it to the file, then delete the old line."
	case "host":
		reload := sshdReload()
		ed := filepath.Join(e.sshConfDir, "ssh_host_ed25519_key")
		rsaKey := filepath.Join(e.sshConfDir, "ssh_host_rsa_key")
		switch k.Family {
		case "RSA":
			return "Weak SSH server host key",
				"Replace it with a 4096-bit key. Clients will see a host key change warning, so tell users first:\n" +
					"    ssh-keygen -t rsa -b 4096 -N '' -f " + rsaKey + "\n" +
					"Then run:\n    " + reload
		case "DSA":
			return "Weak SSH server host key",
				"Delete its HostKey line from sshd_config and the key files, then run:\n    " + reload
		}
		return "Weak SSH server host key",
			"Stop offering it: in sshd_config, list only the stronger host keys:\n" +
				"    HostKey " + ed + "\n" +
				"    HostKey " + rsaKey + "\n" +
				"Then run:\n    " + reload
	case "signing":
		return "Weak git commit signing key",
			"Make a new signing key and point git at it:\n    " + e.newKeyCmd("~/.ssh/git_signing") + "\n" +
				"    git config --global user.signingkey ~/.ssh/git_signing.pub\n" +
				"Add the new .pub to your git host as a signing key."
	case "ca":
		return "Weak SSH certificate authority key (TrustedUserCAKeys)",
			"Create a new CA key (ssh-keygen -t ecdsa -b 384), re-sign user certificates with it, and point TrustedUserCAKeys at the new public key."
	}
	return "Weak SSH key (DSA, RSA under 3072, or ECDSA P-256)",
		"Make a new key:\n    " + e.newKeyCmd("~/.ssh/id_ecdsa384") + "\n" +
			"Put the new .pub on every server and git host that has the old one, update any IdentityFile lines, then delete the old key."
}

// reportKey rates a key and reports it. ctx says what the key is for (user,
// authkeys, host, signing, ca), which decides the fix.
func (e *sysEnv) reportKey(r *Reporter, ctx, where string, k KeyInfo) {
	r.Asset(keyAsset(k, where, map[string]string{"user": "ssh", "authkeys": "ssh-login", "host": "ssh-host", "signing": "git-signing", "ca": "ssh-ca"}[ctx]))
	switch k.Rate() {
	case Fix:
		title, fix := e.keyFixText(ctx, k)
		r.Fix(title, where, fix)
	case Plan:
		r.Plan(planKeysTitle, where, e.planKeysFix())
	case Pass:
		r.Pass(where + " is post-quantum")
	default:
		r.Review("Unrecognized key type", where, "Check what this key is and whether it is still needed.")
	}
}

// keyWhere describes a key's place: path, type and comment.
func keyWhere(path string, k KeyInfo, comment string) string {
	s := path + " (" + k.String()
	if comment != "" {
		s += `, "` + comment + `"`
	}
	return s + ")"
}

// keyWhereUsed is keyWhere plus the ssh config Host entries that use the key.
func (e *sysEnv) keyWhereUsed(path string, k KeyInfo, comment string) string {
	s := keyWhere(path, k, comment)
	if uses := e.keyUses[strings.TrimSuffix(path, ".pub")]; len(uses) > 0 {
		s += ", used for " + strings.Join(uses, ", ")
	}
	return s
}

// checkKeyFile rates every key in a public key file (or authorized_keys).
func (e *sysEnv) checkKeyFile(r *Reporter, ctx, path string) {
	b, err := readSmall(path, maxConfig)
	if err != nil {
		return
	}
	found := false
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, comment, err := ParseKeyLine(l)
		if err != nil {
			continue
		}
		found = true
		if ctx == "user" {
			e.seenKeys[k.FP] = true
		}
		e.reportKey(r, ctx, e.keyWhereUsed(path, k, comment), k)
	}
	if !found && ctx != "authkeys" {
		r.Review("Key file could not be read", path, "It's empty or not a key. Check it with: ssh-keygen -l -f "+path)
	}
}

// checkVersions is the "OpenSSH version" check.
func (e *sysEnv) checkVersions(ctx context.Context, r *Reporter) {
	if e.ssh == "" && e.sshd == "" {
		r.Note(notFound("OpenSSH", "ssh", "sshd"))
		return
	}
	if e.ssh != "" {
		out, _ := run(ctx, e.ssh, "-V")
		checkOpenSSHVersion(r, "ssh client", out, "")
	}
	if e.sshd != "" {
		out, _ := run(ctx, e.sshd, "-V")
		checkOpenSSHVersion(r, "sshd", out, "")
	}
}

// checkSSHServer is the "SSH server settings" check. As root it reads what
// sshd actually uses (sshd -T); otherwise it reads the config files, where a
// +/-/^ list changes the defaults rather than replacing them.
func (e *sysEnv) checkSSHServer(ctx context.Context, r *Reporter) {
	cfgPath := filepath.Join(e.sshConfDir, "sshd_config")
	if _, err := os.Stat(cfgPath); err != nil && e.sshd == "" {
		r.Note("No SSH server (sshd) on this machine.")
		return
	}
	conf, ferr := readSSHConf(cfgPath, e.sshConfDir)
	lines := conf.lines
	reload := sshdReload()
	s := algScope{who: "SSH server", ordered: true, recKex: e.recKex, after: reload,
		howTo: "Set this in " + cfgPath + " (replacing the line shown, if any):"}

	var cfg map[string][]string
	if e.admin && e.sshd != "" {
		out, err := run(ctx, e.sshd, "-T")
		if err == nil {
			cfg = parseDump(out)
		} else {
			r.Review("sshd config could not be read", e.sshd+" -T", "Run sshd -t to find the config error. Settings were read from the files instead.")
		}
	}
	effective := cfg != nil
	if !effective {
		if ferr != nil {
			r.Note("Could not read " + cfgPath + ": " + ferr.Error() + ". Only host key files were checked.")
		} else if !e.admin {
			r.Note("Not running as administrator, so sshd settings were read from its config files rather than from sshd itself.")
		}
		cfg = globalSettings(lines)
		if len(conf.unreadable) > 0 {
			r.Review("Could not read part of the SSH server config", strings.Join(conf.unreadable, ", "),
				"Run the audit as administrator to include them. Settings in them are not reflected below.")
		}
	}

	// value gets a setting; partial is true for +/-/^ lists, which change
	// OpenSSH's defaults rather than replace them.
	value := func(key string) (string, bool, bool) {
		v := first(cfg, key)
		if v == "" {
			return "", false, false
		}
		if !effective {
			switch v[0] {
			case '-':
				return "", false, false // removes from the defaults; nothing it names is allowed
			case '+', '^':
				return v[1:], true, true // adds to the defaults: check what it adds
			}
		}
		return v, false, true
	}

	// Key exchange. sshd -T gives the final list. From the files, an unset
	// or +/-/^ setting is worked out from this OpenSSH version's defaults,
	// as sshd does; without the version, only what it adds is checked.
	sc := s
	sc.where = whereSet(lines, "KexAlgorithms")
	kex := first(cfg, "kexalgorithms")
	switch {
	case effective:
		checkKex(r, sc, kex)
	case ferr != nil || len(conf.unreadable) > 0:
		// What sshd uses is unknown; reported above.
	default:
		var n int
		if e.sshd != "" {
			out, _ := run(ctx, e.sshd, "-V")
			_, n = opensshVersion(out)
		}
		switch {
		case n > 0 && (kex == "" || strings.ContainsAny(kex[:1], "+-^")):
			checkKex(r, sc, applyListOp(kex, sshdDefaultKex(n)))
		case kex != "" && strings.ContainsAny(kex[:1], "+^"):
			sc.partial = true
			checkKex(r, sc, kex[1:])
		case kex != "" && kex[0] != '-':
			checkKex(r, sc, kex)
		}
	}

	pkName := "PubkeyAcceptedAlgorithms"
	v, partial, ok := value("pubkeyacceptedalgorithms")
	if !ok {
		pkName = "PubkeyAcceptedKeyTypes"
		v, partial, ok = value("pubkeyacceptedkeytypes")
	}
	if ok {
		sc := s
		sc.where, sc.partial = whereSet(lines, pkName), partial
		checkSigAlgs(r, sc, pkName, v)
	}
	if v, partial, ok := value("hostkeyalgorithms"); ok && hasAlg(v, "ssh-rsa", "ssh-dss") {
		var keep []string
		for _, a := range splitList(v) {
			if !strings.Contains(a, "nistp256") {
				keep = append(keep, a)
			}
		}
		sc := s
		sc.where, sc.partial = whereSet(lines, "HostKeyAlgorithms"), partial
		checkSigAlgs(r, sc, "HostKeyAlgorithms", strings.Join(keep, ","))
	}
	if v, partial, ok := value("ciphers"); ok {
		sc := s
		sc.where, sc.partial = whereSet(lines, "Ciphers"), partial
		checkCiphers(r, sc, v)
	}
	if v, partial, ok := value("macs"); ok {
		sc := s
		sc.where, sc.partial = whereSet(lines, "MACs"), partial
		checkMACs(r, sc, v)
	}

	// AuthorizedKeysFile decides which files the SSH keys check reads.
	e.authKeysFiles = strings.Fields(first(cfg, "authorizedkeysfile"))
	if len(e.authKeysFiles) == 0 {
		e.authKeysFiles = defaultAuthKeysFiles
	}
	e.checkMatchBlocks(r, s, lines)

	// Host keys
	hostKeys := cfg["hostkey"]
	if len(hostKeys) == 0 {
		hostKeys, _ = filepath.Glob(filepath.Join(e.sshConfDir, "ssh_host_*_key"))
	}
	for _, hk := range hostKeys {
		hk = e.sshPath(hk)
		if _, err := os.Stat(hk + ".pub"); err == nil {
			e.checkKeyFile(r, "host", hk+".pub")
		} else if b, err := readSmall(hk, maxConfig); err == nil {
			if k, err := ParsePrivateKey(b); err == nil {
				e.reportKey(r, "host", keyWhere(hk, k, ""), k)
			}
		}
	}
	if ca := first(cfg, "trustedusercakeys"); ca != "" && ca != "none" {
		e.checkKeyFile(r, "ca", e.sshPath(ca))
	}
}

// checkMatchBlocks checks the settings sshd allows inside Match blocks.
// `sshd -T` only prints the global settings, so these are always read from
// the files.
func (e *sysEnv) checkMatchBlocks(r *Reporter, s algScope, lines []cfgLine) {
	for _, l := range lines {
		if l.key == "match" || !strings.HasPrefix(strings.ToLower(l.block), "match") {
			continue
		}
		where := fmt.Sprintf("%s line %d (in %s)", l.file, l.line, l.block)
		if strings.HasPrefix(l.val, "-") {
			continue // removes algorithms; nothing it names is allowed
		}
		val := strings.TrimLeft(l.val, "+^")
		partial := val != l.val
		switch l.key {
		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "hostbasedacceptedalgorithms", "casignaturealgorithms":
			sc := s
			sc.where, sc.partial = where, partial
			checkSigAlgs(r, sc, l.key, val)
		case "trustedusercakeys":
			if val != "none" {
				e.checkKeyFile(r, "ca", e.sshPath(val))
			}
		case "authorizedkeysfile":
			e.authKeysFiles = append(e.authKeysFiles, strings.Fields(val)...)
		}
	}
}

// sshG runs `ssh -G host` as the person running the audit.
func (e *sysEnv) sshG(ctx context.Context, host string) map[string][]string {
	var out string
	var err error
	if e.admin && runtime.GOOS != "windows" && os.Getenv("SUDO_USER") != "" {
		out, err = run(ctx, "sudo", "-n", "-u", e.user, e.ssh, "-G", "--", host)
	} else {
		out, err = run(ctx, e.ssh, "-G", "--", host)
	}
	if err != nil {
		return nil
	}
	return parseDump(out)
}

// checkSSHClient is the "SSH client settings" check: the defaults from
// `ssh -G`, then each Host in ~/.ssh/config that overrides them. It also
// records which keys each Host uses, for the SSH keys check.
func (e *sysEnv) checkSSHClient(ctx context.Context, r *Reporter) {
	if e.ssh == "" {
		r.Note(notFound("The ssh client", "ssh"))
		return
	}
	userCfg := filepath.Join(e.home, ".ssh", "config")
	sysConf, _ := readSSHConf(filepath.Join(e.sshConfDir, "ssh_config"), e.sshConfDir)
	userConf, _ := readSSHConf(userCfg, filepath.Join(e.home, ".ssh"))
	userLines := userConf.lines
	lines := append(sysConf.lines, userLines...)

	def := e.sshG(ctx, "pqc-audit.invalid")
	if def == nil {
		r.Review("ssh client config could not be read", "ssh -G", "Run ssh -G localhost to see the config error.")
		return
	}
	s := algScope{who: "SSH client", ordered: true, recKex: e.recKex,
		howTo: "Set this in " + userCfg + " (replacing the line shown, if any):"}
	at := func(k string) algScope { c := s; c.where = whereSet(lines, k); return c }
	checkKex(r, at("KexAlgorithms"), first(def, "kexalgorithms"))
	checkSigAlgs(r, at("HostKeyAlgorithms"), "HostKeyAlgorithms", first(def, "hostkeyalgorithms"))
	checkCiphers(r, at("Ciphers"), first(def, "ciphers"))
	checkMACs(r, at("MACs"), first(def, "macs"))

	// Hosts in ~/.ssh/config that override the algorithm settings.
	var hosts []string
	seen := map[string]bool{}
	for _, l := range userLines {
		if l.key != "host" {
			continue
		}
		for _, h := range strings.Fields(l.val) {
			if !strings.ContainsAny(h, "*?!") && !seen[h] && len(hosts) < 40 {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	sshDir := filepath.Join(e.home, ".ssh") + string(filepath.Separator)
	extra := map[string]bool{}
	for _, h := range hosts {
		if ctx.Err() != nil {
			return
		}
		hc := e.sshG(ctx, h)
		if hc == nil {
			continue
		}
		for _, idf := range hc["identityfile"] {
			idf = expandHome(strings.ReplaceAll(idf, "%d", e.home), e.home)
			if strings.Contains(idf, "%") {
				continue // per-connection tokens: can't resolve here
			}
			if _, err := os.Stat(idf); err != nil {
				if _, err := os.Stat(idf + ".pub"); err != nil {
					continue
				}
			}
			if !slices.Contains(e.keyUses[idf], "Host "+h) {
				e.keyUses[idf] = append(e.keyUses[idf], "Host "+h)
			}
			if !strings.HasPrefix(idf, sshDir) && !extra[idf] {
				extra[idf] = true
				e.extraKeys = append(e.extraKeys, idf)
			}
		}
		hs := s
		hs.where = userCfg + " (Host " + h + ")"
		if v := first(hc, "kexalgorithms"); v != first(def, "kexalgorithms") {
			checkKex(r, hs, v)
		}
		if v := first(hc, "ciphers"); v != first(def, "ciphers") {
			checkCiphers(r, hs, v)
		}
		if v := first(hc, "macs"); v != first(def, "macs") {
			checkMACs(r, hs, v)
		}
	}
}

// skipSSHFiles are files in ~/.ssh that are not key files.
var skipSSHFiles = map[string]bool{
	"config": true, "authorized_keys": true, "authorized_keys2": true, "environment": true,
	"rc": true, "allowed_signers": true,
}

// checkPrivateKeyFile rates a private key that has no .pub next to it.
func (e *sysEnv) checkPrivateKeyFile(r *Reporter, path string) bool {
	b, err := readSmall(path, 64<<10)
	if err != nil || !strings.Contains(string(b[:min(len(b), 100)]), "PRIVATE KEY") {
		return false
	}
	k, err := ParsePrivateKey(b)
	if err != nil {
		r.Review("Key file could not be read", path+" ("+err.Error()+")",
			"Write its public half next to it so it can be checked: ssh-keygen -y -f "+path+" > "+path+".pub")
		return true
	}
	if k.FP != "" {
		e.seenKeys[k.FP] = true
	}
	e.reportKey(r, "user", e.keyWhereUsed(path, k, ""), k)
	return true
}

// checkSSHKeys is the "SSH keys and known hosts" check: key files, every
// AuthorizedKeysFile, keys used from outside ~/.ssh, ssh-agent and
// known_hosts, for every user when run as administrator.
func (e *sysEnv) checkSSHKeys(ctx context.Context, r *Reporter) {
	if !e.admin {
		r.Note("Not running as administrator, so only your own keys were checked.")
	}
	total := 0
	authFiles := e.authKeysFiles
	if len(authFiles) == 0 {
		authFiles = defaultAuthKeysFiles
	}
	seenAuth := map[string]bool{}
	for _, u := range e.users {
		dir := filepath.Join(u.home, ".ssh")
		if ents, err := os.ReadDir(dir); err == nil {
			for _, d := range ents {
				name := d.Name()
				path := filepath.Join(dir, name)
				if d.IsDir() || skipSSHFiles[name] || strings.HasPrefix(name, "known_hosts") || strings.HasPrefix(name, "config") {
					continue
				}
				if strings.HasSuffix(name, ".pub") {
					total++
					e.checkKeyFile(r, "user", path)
					continue
				}
				if _, err := os.Stat(path + ".pub"); err == nil {
					continue // rated through its .pub
				}
				if e.checkPrivateKeyFile(r, path) {
					total++
				}
			}
		}
		// authorized_keys, wherever AuthorizedKeysFile puts them.
		for _, pat := range authFiles {
			if pat == "none" {
				continue
			}
			uid := ""
			if lu, err := user.Lookup(u.name); err == nil {
				uid = lu.Uid
			}
			if strings.Contains(pat, "%U") && uid == "" {
				continue // can't resolve the user's ID here
			}
			p := strings.NewReplacer("%%", "%", "%h", u.home, "%u", u.name, "%U", uid).Replace(pat)
			p = e.sshPath(p)
			p = expandHome(p, u.home)
			if !filepath.IsAbs(p) {
				p = filepath.Join(u.home, p)
			}
			if seenAuth[p] {
				continue
			}
			seenAuth[p] = true
			if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
				e.checkKeyFile(r, "authkeys", p)
			}
		}
		e.checkKnownHosts(r, filepath.Join(dir, "known_hosts"))
	}
	if runtime.GOOS == "windows" && e.admin {
		e.checkKeyFile(r, "authkeys", filepath.Join(e.sshConfDir, "administrators_authorized_keys"))
	}
	e.checkKnownHosts(r, filepath.Join(e.sshConfDir, "ssh_known_hosts"))

	// IdentityFile keys that live outside ~/.ssh.
	for _, idf := range e.extraKeys {
		total++
		if _, err := os.Stat(idf + ".pub"); err == nil {
			e.checkKeyFile(r, "user", idf+".pub")
		} else {
			e.checkPrivateKeyFile(r, idf)
		}
	}
	total += e.checkAgent(ctx, r)
	if total == 0 {
		r.Note("No SSH keys found.")
	}
}

// checkKnownHosts flags servers you trust whose host keys are below the
// CNSA 1.0 floor. Ed25519 and other quantum-vulnerable keys are the norm
// today, so only the weak ones are listed.
func (e *sysEnv) checkKnownHosts(r *Reporter, path string) {
	b, err := readSmall(path, 8<<20)
	if err != nil {
		return
	}
	weak := 0
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "@revoked") {
			continue
		}
		ca := strings.HasPrefix(l, "@cert-authority")
		f := strings.Fields(strings.TrimPrefix(l, "@cert-authority"))
		if len(f) < 3 {
			continue
		}
		k, _, err := ParseKeyLine(strings.Join(f[1:], " "))
		if err != nil || k.Rate() != Fix {
			continue
		}
		host := f[0]
		if strings.HasPrefix(host, "|1|") {
			host = "hashed host name"
		}
		if ca {
			host = "certificate authority for " + host
		}
		weak++
		r.Review("Servers you trust that use weak host keys (known_hosts)",
			fmt.Sprintf("%s line %d: %s (%s)", path, i+1, host, k),
			"Ask the servers' admins to switch to Ed25519 or ECDSA P-384 host keys. Remove entries for servers you no longer use:\n    ssh-keygen -R <host>")
	}
	if weak == 0 {
		r.Pass("No weak host keys in " + path)
	}
}

// checkAgent rates keys loaded in ssh-agent that weren't already rated from
// files. It returns how many keys the agent holds.
func (e *sysEnv) checkAgent(ctx context.Context, r *Reporter) int {
	add := lookPath("ssh-add", winOpenSSH("ssh-add.exe"))
	if add == "" || (runtime.GOOS != "windows" && os.Getenv("SSH_AUTH_SOCK") == "") {
		return 0
	}
	out, err := run(ctx, add, "-L")
	if err != nil {
		return 0 // no agent, or no keys in it
	}
	n := 0
	for _, l := range strings.Split(out, "\n") {
		k, comment, err := ParseKeyLine(l)
		if err != nil {
			continue
		}
		n++
		if e.seenKeys[k.FP] {
			continue
		}
		e.seenKeys[k.FP] = true
		e.reportKey(r, "user", keyWhere("ssh-agent", k, comment), k)
	}
	return n
}
