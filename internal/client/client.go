package client

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/bind"
	"github.com/fecailabs/ldapwalk/internal/message"
	"github.com/fecailabs/ldapwalk/internal/search"
)

type Options struct {
	Host    string
	Port    int
	Timeout time.Duration
}

type Conn struct {
	conn   net.Conn
	reader *ber.Reader
	next   int
}

func Dial(opts Options) (*Conn, error) {
	if opts.Port <= 0 {
		opts.Port = 389
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	dialer := net.Dialer{Timeout: opts.Timeout}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port)))
	if err != nil {
		return nil, fmt.Errorf("ldap: dial %s: %w", net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port)), err)
	}
	return &Conn{conn: conn, reader: ber.NewReader(conn), next: 1}, nil
}

func (c *Conn) Bind(dn, password string, timeout time.Duration) (bind.Response, error) {
	id := c.reserve()
	request := bind.Request{DN: dn, Password: password}
	if err := c.send(id, request.Encode()); err != nil {
		return bind.Response{}, err
	}
	msg, err := c.readMessage(id, timeout)
	if err != nil {
		return bind.Response{}, err
	}
	if msg.Tag != message.OpBindResponse {
		return bind.Response{}, fmt.Errorf("ldap: expected bind response, got tag 0x%02x", msg.Tag)
	}
	response, err := bind.ParseOp(msg.Op)
	if err != nil {
		return bind.Response{}, err
	}
	return response, nil
}

func (c *Conn) Search(request search.Request, timeout time.Duration) ([]search.Entry, search.Done, error) {
	id := c.reserve()
	if err := c.send(id, request.Encode()); err != nil {
		return nil, search.Done{}, err
	}
	var entries []search.Entry
	for {
		msg, err := c.readMessage(id, timeout)
		if err != nil {
			return nil, search.Done{}, err
		}
		switch msg.Tag {
		case message.OpSearchEntry:
			entry, err := search.ParseEntryOp(msg.Op)
			if err != nil {
				return nil, search.Done{}, err
			}
			entries = append(entries, entry)
		case message.OpSearchDone:
			done, err := search.ParseDoneOp(msg.Op)
			if err != nil {
				return nil, search.Done{}, err
			}
			return entries, done, nil
		default:
			return nil, search.Done{}, fmt.Errorf("ldap: unexpected tag 0x%02x during search", msg.Tag)
		}
	}
}

func (c *Conn) Unbind(timeout time.Duration) error {
	id := c.reserve()
	c.conn.SetDeadline(time.Now().Add(timeout))
	_, err := c.conn.Write(message.Unbind(id))
	return err
}

func (c *Conn) Close() error {
	return c.conn.Close()
}

func (c *Conn) Addr() string {
	return c.conn.RemoteAddr().String()
}

func (c *Conn) reserve() int {
	id := c.next
	c.next++
	return id
}

func (c *Conn) send(id int, op []byte) error {
	c.conn.SetWriteDeadline(time.Now().Add(writeWindow))
	_, err := c.conn.Write(message.Encode(id, op))
	return err
}

func (c *Conn) readMessage(want int, timeout time.Duration) (message.Message, error) {
	deadline := time.Now().Add(timeout)
	for {
		c.conn.SetDeadline(deadline)
		tag, content, err := c.reader.Read()
		if err != nil {
			return message.Message{}, fmt.Errorf("ldap: read message: %w", err)
		}
		msg, err := message.DecodeParts(tag, content)
		if err != nil {
			return message.Message{}, err
		}
		if msg.ID != want {
			continue
		}
		return msg, nil
	}
}

const writeWindow = 5 * time.Second
