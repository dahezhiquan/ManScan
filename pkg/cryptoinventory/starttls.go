package cryptoinventory

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

// upgrade only requests encryption; it never logs in, sends mail or runs a query.
func upgrade(conn net.Conn, protocol string) (net.Conn, error) {
	if protocol == "tls" {
		return conn, nil
	}
	r := bufio.NewReaderSize(conn, 4096)
	line := func() (string, error) {
		b, err := r.ReadSlice('\n')
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	send := func(s string) error { _, err := io.WriteString(conn, s); return err }
	reply := func(code string) error {
		for i := 0; i < 64; i++ {
			v, err := line()
			if err != nil {
				return err
			}
			if len(v) < 3 || v[:3] != code {
				return fmt.Errorf("unexpected %s upgrade response", protocol)
			}
			if len(v) == 3 || v[3] == ' ' {
				return nil
			}
			if v[3] != '-' {
				return errors.New("malformed multiline response")
			}
		}
		return errors.New("upgrade response too long")
	}
	switch protocol {
	case "smtp":
		if err := reply("220"); err != nil {
			return nil, err
		}
		if err := send("EHLO inventory.example.test\r\n"); err != nil {
			return nil, err
		}
		if err := reply("250"); err != nil {
			return nil, err
		}
		if err := send("STARTTLS\r\n"); err != nil {
			return nil, err
		}
		if err := reply("220"); err != nil {
			return nil, err
		}
	case "ftp":
		if err := reply("220"); err != nil {
			return nil, err
		}
		if err := send("AUTH TLS\r\n"); err != nil {
			return nil, err
		}
		if err := reply("234"); err != nil {
			return nil, err
		}
	case "pop3":
		v, err := line()
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(v, "+OK") {
			return nil, errors.New("POP3 greeting rejected")
		}
		if err := send("STLS\r\n"); err != nil {
			return nil, err
		}
		v, err = line()
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(v, "+OK") {
			return nil, errors.New("POP3 STLS rejected")
		}
	case "imap":
		v, err := line()
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(strings.ToUpper(v), "* OK") {
			return nil, errors.New("IMAP greeting rejected")
		}
		if err := send("a001 STARTTLS\r\n"); err != nil {
			return nil, err
		}
		accepted := false
		for i := 0; i < 64; i++ {
			v, err = line()
			if err != nil {
				return nil, err
			}
			fields := strings.Fields(v)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "a001") {
				accepted = strings.EqualFold(fields[1], "OK")
				break
			}
		}
		if !accepted {
			return nil, errors.New("IMAP STARTTLS rejected")
		}
	case "postgres":
		request := make([]byte, 8)
		binary.BigEndian.PutUint32(request, 8)
		binary.BigEndian.PutUint32(request[4:], 80877103)
		if _, err := conn.Write(request); err != nil {
			return nil, err
		}
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != 'S' {
			return nil, errors.New("PostgreSQL SSLRequest rejected")
		}
	case "ldap":
		oid := []byte("1.3.6.1.4.1.1466.20037")
		request := append([]byte{0x30, byte(7 + len(oid)), 0x02, 0x01, 0x01, 0x77, byte(2 + len(oid)), 0x80, byte(len(oid))}, oid...)
		if _, err := conn.Write(request); err != nil {
			return nil, err
		}
		if err := ldapUpgradeResponse(r); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported TLS upgrade")
	}
	return &bufferedConn{Conn: conn, reader: r}, nil
}

// readBER bounds every allocation and rejects indefinite lengths.
func readBER(r io.Reader) (byte, []byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	n := int(header[1])
	if n&128 != 0 {
		count := n & 127
		if count == 0 || count > 2 {
			return 0, nil, errors.New("invalid BER length")
		}
		var b [2]byte
		if _, err := io.ReadFull(r, b[:count]); err != nil {
			return 0, nil, err
		}
		n = 0
		for _, v := range b[:count] {
			n = n*256 + int(v)
		}
	}
	if n > 16384 {
		return 0, nil, errors.New("BER response too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return header[0], b, err
}

func ldapUpgradeResponse(r io.Reader) error {
	tag, b, err := readBER(r)
	if err != nil {
		return err
	}
	if tag != 0x30 {
		return errors.New("invalid LDAP message")
	}
	body := bytes.NewReader(b)
	tag, b, err = readBER(body)
	if err != nil {
		return err
	}
	if tag != 2 || len(b) != 1 || b[0] != 1 {
		return errors.New("LDAP message ID mismatch")
	}
	tag, b, err = readBER(body)
	if err != nil {
		return err
	}
	if tag != 0x78 {
		return errors.New("expected LDAP ExtendedResponse")
	}
	ext := bytes.NewReader(b)
	tag, b, err = readBER(ext)
	if err != nil {
		return err
	}
	if tag != 0x0a || len(b) != 1 {
		return errors.New("invalid LDAP result code")
	}
	if b[0] != 0 {
		return errors.New("LDAP STARTTLS rejected: " + strconv.Itoa(int(b[0])))
	}
	for i := 0; i < 2; i++ {
		tag, _, err = readBER(ext)
		if err != nil {
			return err
		}
		if tag != 4 {
			return errors.New("invalid LDAP response fields")
		}
	}
	return nil
}
