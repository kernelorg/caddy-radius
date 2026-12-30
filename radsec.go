package caddyradius

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"layeh.com/radius"
)

// RFC 6614 section 2.3: the shared secret inside TLS is always "radsec".
const radsecSecret = "radsec"

// radsecConn is RADIUS over TLS to one server. The connection is kept open
// and re-established when the server has closed it.
type radsecConn struct {
	addr string
	tls  *tls.Config

	mu   sync.Mutex
	conn net.Conn
}

func (c *radsecConn) exchange(ctx context.Context, p *radius.Packet) (*radius.Packet, error) {
	wire, err := p.Encode()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reused := c.conn != nil
	raw, err := c.roundTrip(ctx, wire)
	if err != nil && reused {
		// The server may have closed the idle connection: try a fresh one.
		raw, err = c.roundTrip(ctx, wire)
	}
	if err != nil {
		return nil, err
	}
	if !radius.IsAuthenticResponse(raw, wire, p.Secret) {
		c.closeLocked()
		return nil, errors.New("response authenticator mismatch")
	}
	return radius.Parse(raw, p.Secret)
}

func (c *radsecConn) roundTrip(ctx context.Context, wire []byte) (raw []byte, err error) {
	defer func() {
		if err != nil {
			c.closeLocked()
		}
	}()
	if c.conn == nil {
		d := tls.Dialer{Config: c.tls}
		if c.conn, err = d.DialContext(ctx, "tcp", c.addr); err != nil {
			c.conn = nil
			return nil, err
		}
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err = c.conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if _, err = c.conn.Write(wire); err != nil {
		return nil, err
	}
	header := make([]byte, 4)
	if _, err = io.ReadFull(c.conn, header); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[2:]))
	if n < 20 || n > radius.MaxPacketLength {
		return nil, fmt.Errorf("invalid packet length %d", n)
	}
	raw = make([]byte, n)
	copy(raw, header)
	if _, err = io.ReadFull(c.conn, raw[4:]); err != nil {
		return nil, err
	}
	if raw[1] != wire[1] {
		return nil, errors.New("response identifier mismatch")
	}
	return raw, nil
}

func (c *radsecConn) closeLocked() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

func (c *radsecConn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}

// tlsConfig returns the client TLS settings for one server.
func (a *Auth) tlsConfig(server string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if a.TLSServerName != "" {
		cfg.ServerName = a.TLSServerName
	}
	if a.TLSCA != "" {
		pem, err := os.ReadFile(a.TLSCA)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", a.TLSCA)
		}
	}
	if a.TLSCert != "" || a.TLSKey != "" {
		cert, err := tls.LoadX509KeyPair(a.TLSCert, a.TLSKey)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
