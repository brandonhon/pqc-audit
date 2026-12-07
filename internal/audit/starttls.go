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

// readSMTPReply reads one (possibly multi-line) SMTP or FTP reply and
// returns its code.
func readSMTPReply(br *bufio.Reader) (string, error) {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		if len(line) < 4 {
			return "", errors.New("short reply")
		}
		if line[3] != '-' {
			return line[:3], nil
		}
	}
}

// startTLS runs a protocol's preamble on conn so the next bytes are a TLS
// handshake. Nothing is buffered past the server's go-ahead.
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
	line := func(prefix string) error {
		l, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, prefix) {
			return fmt.Errorf("unexpected reply %q", strings.TrimSpace(l))
		}
		return nil
	}

	var err error
	switch proto {
	case "smtp":
		if err = expect("220"); err == nil {
			if err = send("EHLO pqc-audit.invalid\r\n"); err == nil {
				if err = expect("250"); err == nil {
					if err = send("STARTTLS\r\n"); err == nil {
						err = expect("220")
					}
				}
			}
		}
	case "ftp":
		if err = expect("220"); err == nil {
			if err = send("AUTH TLS\r\n"); err == nil {
				err = expect("234")
			}
		}
	case "imap":
		if err = line("* OK"); err == nil {
			if err = send("a1 STARTTLS\r\n"); err == nil {
				err = line("a1 OK")
			}
		}
	case "pop3":
		if err = line("+OK"); err == nil {
			if err = send("STLS\r\n"); err == nil {
				err = line("+OK")
			}
		}
	case "postgres":
		// SSLRequest: length 8, code 80877103. The server answers 'S' or 'N'.
		req := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)
		if err = send(string(req)); err == nil {
			var b [1]byte
			if _, err = io.ReadFull(conn, b[:]); err == nil && b[0] != 'S' {
				err = errors.New("server does not offer TLS")
			}
		}
	case "ldap":
		// ExtendedRequest for StartTLS (OID 1.3.6.1.4.1.1466.20037), message ID 1.
		oid := "1.3.6.1.4.1.1466.20037"
		req := append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, byte(len(oid))}, oid...)
		if err = send(string(req)); err == nil {
			resp := make([]byte, 512)
			var n int
			if n, err = conn.Read(resp); err == nil && !bytes.Contains(resp[:n], []byte{0x0a, 0x01, 0x00}) {
				err = errors.New("server refused StartTLS")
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
