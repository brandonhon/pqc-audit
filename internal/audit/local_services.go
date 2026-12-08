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
// become loopback. Zones such as %lo are dropped, except on link-local
// addresses, which can't be reached without one.
func connectAddr(host string, port int) string {
	host = strings.Trim(host, "[]")
	if i := strings.Index(host, "%"); i >= 0 {
		if ip := net.ParseIP(host[:i]); ip == nil || !ip.IsLinkLocalUnicast() {
			host = host[:i]
		}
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

// parseDarwinNetstat reads macOS `netstat -an -p tcp`, which lists every
// listening port (lsof only shows other users' ports to root). Addresses
// end in ".port": "127.0.0.1.631", "*.22", "::1.8443".
func parseDarwinNetstat(out string) []listener {
	var ls []listener
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || f[5] != "LISTEN" {
			continue
		}
		i := strings.LastIndex(f[3], ".")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(f[3][i+1:])
		if err != nil {
			continue
		}
		host := f[3][:i]
		if host == "*" && f[0] == "tcp6" { // IPv6 only: 127.0.0.1 would not reach it
			host = "::"
		}
		ls = append(ls, listener{addr: connectAddr(host, port)})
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
		// netstat lists every port; lsof names the programs it can see
		// (+c0: full names, not cut to 9 characters).
		out, err := run(ctx, "netstat", "-an", "-p", "tcp")
		if err != nil {
			return nil, err
		}
		ls := parseDarwinNetstat(out)
		lsofOut, _ := run(ctx, "lsof", "-nP", "+c0", "-iTCP", "-sTCP:LISTEN")
		return withNames(ls, parseLsof(lsofOut)), nil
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

// withNames copies program names and IDs from named onto ls by address,
// and keeps any listener only named has.
func withNames(ls, named []listener) []listener {
	byAddr := map[string]listener{}
	for _, n := range named {
		byAddr[n.addr] = n
	}
	for i := range ls {
		if n, ok := byAddr[ls[i].addr]; ok {
			ls[i] = n
			delete(byAddr, n.addr)
		}
	}
	for _, n := range named { // in lsof order, for a stable result
		if _, ok := byAddr[n.addr]; ok {
			ls = append(ls, n)
		}
	}
	return ls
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

// parseSCQuery reads `sc.exe query type= service state= all` into
// display names by service name: "TermService" -> "Remote Desktop Services".
func parseSCQuery(out string) map[string]string {
	names := map[string]string{}
	var svc string
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ": ")
		switch {
		case !ok:
		case k == "SERVICE_NAME":
			svc = strings.TrimSpace(v)
		case k == "DISPLAY_NAME" && svc != "":
			names[svc] = strings.TrimSpace(v)
		}
	}
	return names
}

// windowsOwner describes the process pid for a finding. Services are shown
// by the name the Services app uses, with the name Get-Service and sc take
// in brackets when it differs.
func windowsOwner(procs map[int]winProc, display map[string]string, pid int) string {
	if pid == 4 {
		// The kernel's HTTP server, shared by IIS, WinRM and others.
		return "System: HTTP.sys, used by IIS, WinRM and other Windows web services"
	}
	p, ok := procs[pid]
	if !ok {
		return ""
	}
	if p.services == "" {
		return p.image
	}
	var svcs []string
	for _, name := range strings.Split(p.services, ",") {
		if d := display[name]; d != "" && d != name {
			name = d + " [" + name + "]"
		}
		svcs = append(svcs, name)
	}
	label := ", service "
	if len(svcs) > 1 {
		label = ", services "
	}
	return p.image + label + strings.Join(svcs, ", ")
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
		scOut, _ := run(ctx, "sc.exe", "query", "type=", "service", "state=", "all")
		display := parseSCQuery(scOut)
		for i := range ls {
			ls[i].proc = windowsOwner(procs, display, ls[i].pid)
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
	_, p, _ := net.SplitHostPort(l.addr)
	port, _ := strconv.Atoi(p)
	if usual, ok := usualTLSPorts[port]; ok {
		return " — program not visible; this port is usually " + usual
	}
	return " — program not visible"
}

// speaksTLS reports whether a TLS handshake succeeds at addr.
func speaksTLS(ctx context.Context, addr string, timeout time.Duration) bool {
	host, _, _ := net.SplitHostPort(addr)
	t := tlsTarget{host: host, addr: addr, timeout: timeout}
	_, err := t.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allSuites()})
	return err == nil
}

// maxTLSServices caps how many local TLS services get the full check.
const maxTLSServices = 40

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

	n := 0 // TLS services found
	for i, l := range ls {
		if !isTLS[i] || ctx.Err() != nil {
			continue
		}
		if n++; n > maxTLSServices {
			continue
		}
		where := l.addr + ownerText(l)
		host, _, _ := net.SplitHostPort(l.addr)
		p := &tlsProbe{t: tlsTarget{host: host, addr: l.addr, timeout: 3 * time.Second}, where: where}
		if err := p.connect(ctx); err != nil {
			if ctx.Err() == nil {
				r.Review("Could not connect over TLS", where+" ("+err.Error()+")",
					"It answered TLS a moment earlier. Run the audit again; if it keeps failing, check the service's TLS settings.")
			}
			continue
		}
		p.versions(ctx, r)
		p.pq(ctx, r)
		p.ciphers(ctx, r)
		p.cert(ctx, r, false)
	}
	msg := fmt.Sprintf("Checked %d listening ports; %d use TLS.", len(ls), n)
	if n > maxTLSServices {
		msg += fmt.Sprintf(" Only the first %d were audited.", maxTLSServices)
	}
	if !e.admin && runtime.GOOS != "windows" {
		msg += " Run as administrator to see which program owns each port."
	}
	r.Note(msg + " Services that start TLS later (STARTTLS, such as mail on port 25) are covered by the config checks instead.")
}
