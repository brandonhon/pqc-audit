package audit

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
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

// ssProc finds the program name in `ss -p` output.
var ssProc = regexp.MustCompile(`users:\(\("([^"]+)"`)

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

// parseLsof reads `lsof -nP -iTCP -sTCP:LISTEN` (macOS).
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
		ls = append(ls, listener{addr: connectAddr(name[:i], port), proc: f[0]})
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
		ls = append(ls, listener{addr: connectAddr(f[1][:i], port), proc: "PID " + f[4]})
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
		out, err := run(ctx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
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

	n := 0
	for i, l := range ls {
		if !isTLS[i] || ctx.Err() != nil {
			continue
		}
		if n++; n > 40 {
			r.Note("Stopped after 40 TLS services.")
			break
		}
		where := l.addr
		if l.proc != "" {
			where += " (" + l.proc + ")"
		}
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
