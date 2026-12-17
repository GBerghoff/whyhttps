package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	maxStartTLSLineLen   = 4096
	maxStartTLSMultiline = 64
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func wrapBufferedConn(conn net.Conn, r *bufio.Reader) net.Conn {
	if r == nil || r.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, r: r}
}

// negotiateStartTLS performs plaintext protocol negotiation on conn before wrapping it in TLS.
func negotiateStartTLS(ctx context.Context, conn net.Conn, protocol string) (net.Conn, string, string, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	switch protocol {
	case "postgres":
		return negotiatePostgresStartTLS(conn)
	case "smtp":
		return negotiateSMTPStartTLS(conn)
	case "imap":
		return negotiateIMAPStartTLS(conn)
	default:
		return conn, "", "starttls_failed", fmt.Errorf("unsupported STARTTLS protocol %q", protocol)
	}
}

func negotiatePostgresStartTLS(conn net.Conn) (net.Conn, string, string, error) {
	// PostgreSQL SSLRequest packet: Int32(8) followed by Int32(80877103).
	sslRequest := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslRequest); err != nil {
		return conn, "", "starttls_failed", fmt.Errorf("failed writing PostgreSQL SSLRequest: %w", err)
	}

	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return conn, "", "starttls_failed", fmt.Errorf("failed reading PostgreSQL SSLRequest response: %w", err)
	}

	switch resp[0] {
	case 'S':
		return conn, "PostgreSQL SSLRequest accepted ('S')", "", nil
	case 'N':
		return conn, "PostgreSQL SSLRequest rejected ('N')", "starttls_not_supported",
			errors.New("PostgreSQL server refused TLS upgrade ('N'; server likely has ssl = off)")
	case 'E':
		return conn, "PostgreSQL ErrorResponse ('E')", "starttls_failed",
			errors.New("PostgreSQL server returned an error response ('E') to SSLRequest")
	default:
		return conn, "", "starttls_failed", fmt.Errorf("unexpected PostgreSQL SSLRequest response byte 0x%02x", resp[0])
	}
}

func negotiateSMTPStartTLS(conn net.Conn) (net.Conn, string, string, error) {
	br := bufio.NewReader(conn)

	code, greetingLines, err := readSMTPReply(br)
	if err != nil {
		return conn, "", "starttls_failed", fmt.Errorf("failed reading SMTP greeting: %w", err)
	}
	banner := strings.Join(greetingLines, " | ")
	if code != "220" {
		return conn, banner, "starttls_failed", fmt.Errorf("expected SMTP 220 greeting, got %s (%s)", code, banner)
	}

	if _, err := io.WriteString(conn, "EHLO whyhttps.local\r\n"); err != nil {
		return conn, banner, "starttls_failed", fmt.Errorf("failed sending SMTP EHLO: %w", err)
	}

	ehloCode, ehloLines, err := readSMTPReply(br)
	if err != nil {
		return conn, banner, "starttls_failed", fmt.Errorf("failed reading SMTP EHLO response: %w", err)
	}
	if ehloCode != "250" {
		return conn, banner, "starttls_failed", fmt.Errorf("SMTP EHLO failed with %s (%s)", ehloCode, strings.Join(ehloLines, " | "))
	}

	if !smtpHasSTARTTLS(ehloLines) {
		return conn, banner, "starttls_not_supported", errors.New("SMTP server did not advertise STARTTLS capability in EHLO response")
	}

	if _, err := io.WriteString(conn, "STARTTLS\r\n"); err != nil {
		return conn, banner, "starttls_failed", fmt.Errorf("failed sending SMTP STARTTLS: %w", err)
	}

	stCode, stLines, err := readSMTPReply(br)
	if err != nil {
		return conn, banner, "starttls_failed", fmt.Errorf("failed reading SMTP STARTTLS response: %w", err)
	}
	if stCode != "220" {
		return conn, banner, "starttls_not_supported", fmt.Errorf("SMTP server rejected STARTTLS with %s (%s)", stCode, strings.Join(stLines, " | "))
	}

	return wrapBufferedConn(conn, br), banner, "", nil
}

func readSMTPReply(br *bufio.Reader) (string, []string, error) {
	lines := make([]string, 0, 4)
	var code string
	for i := 0; i < maxStartTLSMultiline; i++ {
		line, err := readProtocolLine(br)
		if err != nil {
			return "", nil, err
		}
		if len(line) < 3 {
			return "", nil, fmt.Errorf("malformed SMTP response line %q", line)
		}
		lineCode := line[:3]
		if code == "" {
			code = lineCode
		}
		lines = append(lines, line)
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
		if line[3] != '-' {
			return "", nil, fmt.Errorf("malformed SMTP multiline separator in %q", line)
		}
	}
	return "", nil, errors.New("SMTP multiline reply exceeded maximum line count")
}

func smtpHasSTARTTLS(lines []string) bool {
	for _, line := range lines {
		if len(line) <= 4 {
			continue
		}
		rest := strings.TrimSpace(line[4:])
		fields := strings.Fields(rest)
		if len(fields) > 0 && strings.EqualFold(fields[0], "STARTTLS") {
			return true
		}
	}
	return false
}

func negotiateIMAPStartTLS(conn net.Conn) (net.Conn, string, string, error) {
	br := bufio.NewReader(conn)

	greeting, err := readProtocolLine(br)
	if err != nil {
		return conn, "", "starttls_failed", fmt.Errorf("failed reading IMAP greeting: %w", err)
	}
	upperGreeting := strings.ToUpper(greeting)
	if !strings.HasPrefix(upperGreeting, "* OK") && !strings.HasPrefix(upperGreeting, "* PREAUTH") {
		return conn, greeting, "starttls_failed", fmt.Errorf("expected IMAP '* OK' greeting, got %q", greeting)
	}

	const tag = "a001"
	if _, err := io.WriteString(conn, tag+" STARTTLS\r\n"); err != nil {
		return conn, greeting, "starttls_failed", fmt.Errorf("failed sending IMAP STARTTLS: %w", err)
	}

	for i := 0; i < maxStartTLSMultiline; i++ {
		line, err := readProtocolLine(br)
		if err != nil {
			return conn, greeting, "starttls_failed", fmt.Errorf("failed reading IMAP STARTTLS response: %w", err)
		}
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "* ") || strings.HasPrefix(upper, "+") {
			continue
		}
		if !strings.HasPrefix(upper, "A001 ") {
			continue
		}
		rest := strings.TrimSpace(line[len(tag)+1:])
		upperRest := strings.ToUpper(rest)
		switch {
		case upperRest == "OK" || strings.HasPrefix(upperRest, "OK "):
			return wrapBufferedConn(conn, br), greeting, "", nil
		case upperRest == "NO" || strings.HasPrefix(upperRest, "NO ") ||
			upperRest == "BAD" || strings.HasPrefix(upperRest, "BAD "):
			return conn, greeting, "starttls_not_supported", fmt.Errorf("IMAP server rejected STARTTLS (%s)", line)
		default:
			return conn, greeting, "starttls_failed", fmt.Errorf("unexpected IMAP STARTTLS reply: %s", line)
		}
	}

	return conn, greeting, "starttls_failed", errors.New("IMAP server sent too many untagged lines before tagged STARTTLS response")
}

func readProtocolLine(br *bufio.Reader) (string, error) {
	line, isPrefix, err := br.ReadLine()
	if err != nil {
		return "", err
	}
	if isPrefix {
		return "", fmt.Errorf("protocol line exceeded %d bytes", maxStartTLSLineLen)
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}
