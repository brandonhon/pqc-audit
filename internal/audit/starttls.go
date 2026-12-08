package audit

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// STARTTLS protocols: the default port for each, and the ports that imply
// one when no scheme is given. Ports with implicit TLS (465, 993, 995,
// 636) need no preamble and are scanned like a website.
var starttlsPorts = map[string]string{
	"smtp": "25", "submission": "587", "imap": "143", "pop3": "110", "ftp": "21", "postgres": "5432", "ldap": "389",
}
var portStarttls = map[string]string{
	"25": "smtp", "587": "smtp", "143": "imap", "110": "pop3", "21": "ftp", "5432": "postgres", "389": "ldap",
}

// tlsTargetFrom reads a scan target: a host, host:port, https:// URL, or a
// STARTTLS URL such as smtp://mail.example.com.
func tlsTargetFrom(target string) (host, port, proto string, err error) {
	scheme := ""
	if i := strings.Index(target, "://"); i > 0 {
		scheme = strings.ToLower(target[:i])
	}
	def := "443"
	switch scheme {
	case "", "https", "http", "tls":
	case "postgresql":
		scheme = "postgres"
		fallthrough
	default:
		p, ok := starttlsPorts[scheme]
		if !ok {
			return "", "", "", fmt.Errorf("unknown scheme %q: use https://, smtp://, submission://, imap://, pop3://, ftp://, postgres:// or ldap://", scheme)
		}
		def = p
		target = "tls://" + strings.TrimPrefix(target[strings.Index(target, "://")+3:], "//")
	}
	if host, port, err = ParseTarget(target, def); err != nil {
		return "", "", "", err
	}
	switch {
	case scheme == "submission":
		proto = "smtp"
	case starttlsPorts[scheme] != "":
		proto = scheme
	case scheme == "":
		proto = portStarttls[port]
	}
	return host, port, proto, nil
}

// displayTarget is how a TLS target is shown: smtp://host:25, host:8443 or host.
func displayTarget(host, port, proto string) string {
	hp := net.JoinHostPort(host, port)
	switch {
	case proto != "":
		return proto + "://" + hp
	case port == "443":
		return host
	}
	return hp
}

// maxLine caps any line read from a server, so a hostile one can't make
// the audit buffer an endless line.
const maxLine = 4096

// readLine reads one line of at most maxLine bytes.
func readLine(br *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		b = append(b, c)
		if c == '\n' {
			return string(b), nil
		}
		if len(b) >= maxLine {
			return "", errors.New("line too long")
		}
	}
}

// readSMTPReply reads one SMTP or FTP reply and returns its code. A
// multi-line reply starts "NNN-" and ends with a line starting "NNN "; the
// lines between may hold any text (RFC 959, RFC 5321).
func readSMTPReply(br *bufio.Reader) (string, error) {
	line, err := readLine(br)
	if err != nil {
		return "", err
	}
	if len(line) < 3 {
		return "", errors.New("short reply")
	}
	code := line[:3]
	if len(line) < 4 || line[3] != '-' {
		return code, nil
	}
	for {
		line, err = readLine(br)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, code+" ") || strings.TrimRight(line, "\r\n") == code {
			return code, nil
		}
	}
}

// readBER reads one BER-encoded LDAP message, however the server splits it.
func readBER(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])
	if n&0x80 != 0 { // long form: the next n&0x7f bytes hold the length
		lb := make([]byte, n&0x7f)
		if len(lb) == 0 || len(lb) > 3 {
			return nil, errors.New("bad LDAP reply")
		}
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range lb {
			n = n<<8 | int(b)
		}
	}
	if n > 64<<10 {
		return nil, errors.New("LDAP reply too long")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

// errNoTLS means the server answered but refused to start TLS: its traffic
// is in the clear.
var errNoTLS = errors.New("server does not offer TLS")

// startTLS runs a protocol's preamble on conn so the next bytes are a TLS
// handshake. Nothing is buffered past the server's go-ahead. A server that
// says no returns an error wrapping errNoTLS.
func startTLS(conn net.Conn, proto string) error {
	br := bufio.NewReaderSize(conn, 4096)
	send := func(s string) error { _, err := io.WriteString(conn, s); return err }
	expect := func(want string) error {
		code, err := readSMTPReply(br)
		if err != nil {
			return err
		}
		if code != want {
			return fmt.Errorf("server replied %s, expected %s", code, want)
		}
		return nil
	}
	// goAhead reads the reply to the request to start TLS: want, or a 5xx
	// refusal (errNoTLS). A 4xx, such as 421 for too many connections, is
	// a temporary failure, not a refusal.
	goAhead := func(want string) error {
		code, err := readSMTPReply(br)
		switch {
		case err != nil:
			return err
		case code == want:
			return nil
		case strings.HasPrefix(code, "5"):
			return fmt.Errorf("%w (reply %s)", errNoTLS, code)
		}
		return fmt.Errorf("server replied %s, expected %s", code, want)
	}
	// line waits for a line starting with prefix and keeps it in last.
	// Untagged IMAP lines ("* CAPABILITY ...") may come first and are skipped.
	var last string
	line := func(prefix string) error {
		for {
			l, err := readLine(br)
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, prefix) {
				last = l
				return nil
			}
			if !strings.HasPrefix(l, "* ") {
				return fmt.Errorf("unexpected reply %q", strings.TrimSpace(l))
			}
		}
	}

	var err error
	switch proto {
	case "smtp":
		if err = expect("220"); err == nil {
			if err = send("EHLO pqc-audit.invalid\r\n"); err == nil {
				if err = expect("250"); err == nil {
					if err = send("STARTTLS\r\n"); err == nil {
						err = goAhead("220")
					}
				}
			}
		}
	case "ftp":
		if err = expect("220"); err == nil {
			if err = send("AUTH TLS\r\n"); err == nil {
				err = goAhead("234")
			}
		}
	case "imap":
		if err = line("* OK"); err == nil {
			if err = send("a1 STARTTLS\r\n"); err == nil {
				if err = line("a1 "); err == nil && !strings.HasPrefix(last, "a1 OK") {
					err = errNoTLS
				}
			}
		}
	case "pop3":
		if err = line("+OK"); err == nil {
			if err = send("STLS\r\n"); err == nil {
				if err = line(""); err == nil && !strings.HasPrefix(last, "+OK") {
					err = errNoTLS
				}
			}
		}
	case "postgres":
		// SSLRequest: length 8, code 80877103. The server answers 'S' or 'N'.
		req := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)
		if err = send(string(req)); err == nil {
			var b [1]byte
			if _, err = io.ReadFull(conn, b[:]); err == nil && b[0] != 'S' {
				err = errNoTLS
			}
		}
	case "ldap":
		// ExtendedRequest for StartTLS (OID 1.3.6.1.4.1.1466.20037), message ID 1.
		oid := "1.3.6.1.4.1.1466.20037"
		req := append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, byte(len(oid))}, oid...)
		if err = send(string(req)); err == nil {
			var resp []byte
			if resp, err = readBER(conn); err == nil && !bytes.Contains(resp, []byte{0x0a, 0x01, 0x00}) {
				err = errNoTLS
			}
		}
	default:
		err = fmt.Errorf("unsupported STARTTLS protocol %q", proto)
	}
	if err != nil {
		return fmt.Errorf("%s STARTTLS: %w", proto, err)
	}
	if br.Buffered() > 0 {
		return fmt.Errorf("%s STARTTLS: server sent data before the TLS handshake", proto)
	}
	return nil
}
