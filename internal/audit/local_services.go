package audit

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// listener is a listening TCP port.
type listener struct {
	addr string // where to connect: host:port
	proc string // the program listening, when known
	pid  int    // its process ID, when known (0 if not)
}

// connectAddr turns a listen address into one we can dial: wildcards
// become loopback. Zone suffixes such as %lo are dropped.
func connectAddr(host string, port int) string {
	host = strings.Trim(host, "[]")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i]
	}
	switch host {
	case "", "*", "0.0.0.0":
		host = "127.0.0.1"
	case "::", "::0":
		host = "::1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// ssProc finds the process name and ID in `ss -p` output.
var ssProc = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)

// parseSS reads `ss -Hltnp` output.
func parseSS(out string) []listener {
	var ls []listener
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		li := listener{addr: connectAddr(local[:i], port)}
		if m := ssProc.FindStringSubmatch(l); m != nil {
			li.proc = m[1]
			li.pid, _ = strconv.Atoi(m[2])
		}
		ls = append(ls, li)
	}
	return ls
}

// parseProcNetTCP reads /proc/net/tcp or tcp6, keeping LISTEN sockets.
func parseProcNetTCP(data string) []listener {
	var ls []listener
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" { // 0A = LISTEN
			continue
		}
		hostHex, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(hostHex)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		// The kernel prints each 32-bit word in host (little-endian) order.
		for w := 0; w < len(raw); w += 4 {
			raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
		}
		ls = append(ls, listener{addr: connectAddr(net.IP(raw).String(), int(port))})
	}
	return ls
}

// parseLsof reads `lsof -nP +c0 -iTCP -sTCP:LISTEN` (macOS).
func parseLsof(out string) []listener {
	var ls []listener
	for _, l := range strings.Split(out, "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 9 {
			continue
		}
		name := f[8]
		i := strings.LastIndex(name, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(name[i+1:])
		if err != nil {
			continue
		}
		pid, _ := strconv.Atoi(f[1])
		ls = append(ls, listener{addr: connectAddr(name[:i], port), proc: f[0], pid: pid})
	}
	return ls
}

// parseNetstat reads Windows `netstat -ano -p TCP` / `-p TCPv6`.
func parseNetstat(out string) []listener {
	var ls []listener
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || !strings.EqualFold(f[0], "TCP") || f[3] != "LISTENING" {
			continue
		}
		i := strings.LastIndex(f[1], ":")
		port, err := strconv.Atoi(f[1][i+1:])
		if i < 0 || err != nil {
			continue
		}
		pid, _ := strconv.Atoi(f[4])
		ls = append(ls, listener{addr: connectAddr(f[1][:i], port), pid: pid})
	}
	return ls
}

// listListeners lists listening TCP ports with the tool each OS has:
// ss (or /proc/net/tcp) on Linux, lsof on macOS, netstat on Windows.
func listListeners(ctx context.Context) ([]listener, error) {
	switch runtime.GOOS {
	case "linux":
		if ss := lookPath("ss"); ss != "" {
			if out, err := run(ctx, ss, "-Hltnp"); err == nil {
				return parseSS(out), nil
			}
		}
		var ls []listener
		for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			if b, err := os.ReadFile(f); err == nil {
				ls = append(ls, parseProcNetTCP(string(b))...)
			}
		}
		return ls, nil
	case "darwin":
		// +c0: full program names (lsof cuts them to 9 characters otherwise).
		out, err := run(ctx, "lsof", "-nP", "+c0", "-iTCP", "-sTCP:LISTEN")
		if err != nil && out == "" {
			return nil, err
		}
		return parseLsof(out), nil
	case "windows":
		var ls []listener
		for _, p := range []string{"TCP", "TCPv6"} {
			out, err := run(ctx, "netstat", "-ano", "-p", p)
			if err != nil {
				return nil, err
			}
			ls = append(ls, parseNetstat(out)...)
		}
		return ls, nil
	}
	return nil, fmt.Errorf("listing ports is not supported on %s", runtime.GOOS)
}

// linuxOwner describes the process pid for a finding: the program (from
// /proc/PID/exe, since the name ss shows can be a renamed thread such as
// "MainThread"), its systemd service, and for docker-proxy the container
// it forwards to. name is what ss showed; it is used when /proc can't be
// read. procDir is /proc, or a test directory.
func linuxOwner(procDir string, pid int, name string) string {
	dir := filepath.Join(procDir, strconv.Itoa(pid))
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		name = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	if name == "" {
		return ""
	}
	parts := []string{name}
	if b, err := os.ReadFile(filepath.Join(dir, "cgroup")); err == nil {
		// cgroup v2: "0::/system.slice/nginx.service". Only a unit at the
		// end of the path is the service itself; user@1000.service in the
		// middle of a path just holds a user's session.
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			path := line[strings.LastIndex(line, ":")+1:]
			if unit := filepath.Base(path); strings.HasSuffix(unit, ".service") && !strings.HasPrefix(unit, "user@") {
				parts = append(parts, "service "+unit)
				break
			}
		}
	}
	if name == "docker-proxy" {
		if b, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
			args := strings.Split(string(b), "\x00")
			var ip, port string
			for i := 0; i+1 < len(args); i++ {
				switch args[i] {
				case "-container-ip":
					ip = args[i+1]
				case "-container-port":
					port = args[i+1]
				}
			}
			if ip != "" && port != "" {
				parts = append(parts, "forwards to container "+net.JoinHostPort(ip, port))
			}
		}
	}
	return strings.Join(parts, ", ")
}

// winProc is a Windows process from `tasklist /svc`.
type winProc struct {
	image    string
	services string // comma-separated service names, or "" for none
}

// parseTasklist reads `tasklist /svc /fo csv /nh`:
// "svchost.exe","1048","RpcEptMapper,RpcSs".
func parseTasklist(out string) map[int]winProc {
	procs := map[int]winProc{}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		return procs
	}
	for _, f := range rows {
		if len(f) < 3 {
			continue
		}
		pid, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		svc := f[2]
		if svc == "N/A" {
			svc = ""
		}
		procs[pid] = winProc{image: f[0], services: svc}
	}
	return procs
}

// windowsOwner describes the process pid for a finding.
func windowsOwner(procs map[int]winProc, pid int) string {
	if pid == 4 {
		// The kernel's HTTP server, shared by IIS, WinRM and others.
		return "System: HTTP.sys, used by IIS, WinRM and other Windows web services"
	}
	p, ok := procs[pid]
	if !ok {
		return ""
	}
	switch {
	case p.services == "":
		return p.image
	case strings.Contains(p.services, ","):
		return p.image + ", services " + strings.ReplaceAll(p.services, ",", ", ")
	default:
		return p.image + ", service " + p.services
	}
}

// describeOwners replaces each listener's process name with a fuller
// description where the OS lets us read one. Process IDs are left out of
// the text: they change on every restart, and findings are compared with
// the last audit by their text.
func describeOwners(ctx context.Context, ls []listener) {
	switch runtime.GOOS {
	case "linux":
		for i := range ls {
			if ls[i].pid > 0 {
				ls[i].proc = linuxOwner("/proc", ls[i].pid, ls[i].proc)
			}
		}
	case "windows":
		out, err := run(ctx, "tasklist", "/svc", "/fo", "csv", "/nh")
		if err != nil {
			return
		}
		procs := parseTasklist(out)
		for i := range ls {
			ls[i].proc = windowsOwner(procs, ls[i].pid)
		}
	}
}

// usualTLSPorts names what usually listens on common TLS ports. It is only
// shown when the program can't be seen (without administrator rights).
var usualTLSPorts = map[int]string{
	443: "HTTPS", 465: "SMTP over TLS", 636: "LDAP over TLS", 853: "DNS over TLS",
	990: "FTP over TLS", 993: "IMAP over TLS", 995: "POP3 over TLS",
	2376: "the Docker API", 2379: "etcd", 2380: "etcd", 3269: "the Active Directory global catalog",
	5061: "SIP over TLS", 5986: "WinRM", 6443: "the Kubernetes API", 8200: "HashiCorp Vault",
	8443: "HTTPS", 9200: "Elasticsearch", 10250: "the Kubernetes kubelet",
}

// ownerText is the part of a finding's place that says what listens on
// the port, so the user knows which program to reconfigure. It follows a
// dash, not parentheses, because the TLS checks add their own details in
// parentheses after the place.
func ownerText(l listener) string {
	if l.proc != "" {
		return " — " + l.proc
	}
	port, _ := strconv.Atoi(l.addr[strings.LastIndex(l.addr, ":")+1:])
	if usual, ok := usualTLSPorts[port]; ok {
		return " — program not visible; this port is usually " + usual
	}
	return " — program not visible"
}

// speaksTLS reports whether a TLS handshake succeeds at addr.
func speaksTLS(ctx context.Context, addr string, timeout time.Duration) bool {
	t := tlsTarget{host: strings.Trim(addr[:strings.LastIndex(addr, ":")], "[]"), addr: addr, timeout: timeout}
	_, err := t.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allSuites()})
	return err == nil
}

// checkServices is the "Listening TLS services" check: it finds which
// local ports speak TLS and runs the website checks on them.
func (e *sysEnv) checkServices(ctx context.Context, r *Reporter) {
	all, err := listListeners(ctx)
	if err != nil {
		r.Note("Could not list listening ports: " + err.Error())
		return
	}
	seen := map[string]bool{}
	var ls []listener
	for _, l := range all {
		if seen[l.addr] || strings.HasSuffix(l.addr, ":"+strconv.Itoa(e.opts.SelfPort)) {
			continue
		}
		seen[l.addr] = true
		ls = append(ls, l)
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].addr < ls[j].addr })

	// Find the TLS services first, in parallel: most ports aren't TLS and
	// some just wait, so each gets a short timeout.
	isTLS := make([]bool, len(ls))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 24)
	for i := range ls {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			isTLS[i] = speaksTLS(ctx, ls[i].addr, 2*time.Second)
		}(i)
	}
	wg.Wait()
	describeOwners(ctx, ls)

	n := 0
	for i, l := range ls {
		if !isTLS[i] || ctx.Err() != nil {
			continue
		}
		if n++; n > 40 {
			r.Note("Stopped after 40 TLS services.")
			break
		}
		where := l.addr + ownerText(l)
		host := strings.Trim(l.addr[:strings.LastIndex(l.addr, ":")], "[]")
		p := &tlsProbe{t: tlsTarget{host: host, addr: l.addr, timeout: 3 * time.Second}, where: where}
		if err := p.connect(ctx); err != nil {
			continue
		}
		p.versions(ctx, r)
		p.pq(ctx, r)
		p.ciphers(ctx, r)
		p.cert(r, false)
	}
	msg := fmt.Sprintf("Checked %d listening ports; %d use TLS.", len(ls), n)
	if !e.admin && runtime.GOOS != "windows" {
		msg += " Run as administrator to see which program owns each port."
	}
	r.Note(msg + " Services that start TLS later (STARTTLS, such as mail on port 25) are covered by the config checks instead.")
}
