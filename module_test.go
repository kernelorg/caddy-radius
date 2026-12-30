package caddyradius

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

func server(t *testing.T, hits *atomic.Int32) string {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := radius.PacketServer{
		SecretSource: radius.StaticSecretSource([]byte("s3cret")),
		Handler: radius.HandlerFunc(func(w radius.ResponseWriter, r *radius.Request) {
			hits.Add(1)
			name, pass := rfc2865.UserName_GetString(r.Packet), rfc2865.UserPassword_GetString(r.Packet)
			if pass != "good" {
				w.Write(r.Response(radius.CodeAccessReject))
				return
			}
			res := r.Response(radius.CodeAccessAccept)
			if name == "phone" {
				rfc2865.FilterID_AddString(res, "other")
				rfc2865.FilterID_AddString(res, "web")
			}
			w.Write(res)
		}),
	}
	go s.Serve(conn)
	t.Cleanup(func() { s.Shutdown(context.Background()) })
	return conn.LocalAddr().String()
}

func TestAuthenticate(t *testing.T) {
	var hits atomic.Int32
	hash, _ := bcrypt.GenerateFromPassword([]byte("devpass"), bcrypt.MinCost)
	a := &Auth{
		Servers: []string{server(t, &hits)}, Secret: "s3cret", RequireFilterID: "web",
		Users: map[string]string{"dev": string(hash)}, MaxFailures: 4, logger: zap.NewNop(),
	}
	if err := a.setup(); err != nil {
		t.Fatal(err)
	}
	try := func(name, pass string, want bool, wantHits int32) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetBasicAuth(name, pass)
		u, ok, err := a.Authenticate(httptest.NewRecorder(), r)
		if ok != want || err != nil || (ok && u.ID != name) {
			t.Fatalf("%s/%s: ok=%v err=%v", name, pass, ok, err)
		}
		if hits.Load() != wantHits {
			t.Fatalf("%s/%s: RADIUS hits %d, want %d", name, pass, hits.Load(), wantHits)
		}
	}
	try("dev", "devpass", true, 0) // local user
	try("dev", "good", false, 0)   // local name never goes to RADIUS
	try("phone", "good", true, 1)  // RADIUS with Filter-Id
	try("phone", "good", true, 1)  // cached
	try("phone", "bad", false, 2)  // reject
	try("admin", "good", false, 3) // right password, no Filter-Id
	try("phone", "bad", false, 4)  // fourth failure
	try("phone", "good", false, 4) // now blocked
}

func TestExpand(t *testing.T) {
	t.Setenv("T_SERVER", "10.0.0.1:1812")
	t.Setenv("T_EMPTY", "")
	a := &Auth{Servers: []string{"{env.T_SERVER}"}, Secret: "x", RequireFilterID: "web"}
	if err := a.expand(caddy.NewReplacer()); err != nil || a.Servers[0] != "10.0.0.1:1812" {
		t.Fatalf("servers=%v err=%v", a.Servers, err)
	}
	a.RequireFilterID = "{env.T_EMPTY}"
	if a.expand(caddy.NewReplacer()) == nil {
		t.Fatal("empty Filter-Id accepted")
	}
}

// radsecServer answers one request per connection and then closes it, like a
// server dropping idle clients. It returns the address and its CA file.
func radsecServer(t *testing.T, conns *atomic.Int32) (string, string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				conns.Add(1)
				n := binary.BigEndian.Uint16(buf[2:4])
				if _, err := io.ReadFull(c, buf[4:n]); err != nil {
					return
				}
				p, err := radius.Parse(buf[:n], []byte(radsecSecret))
				if err != nil {
					return
				}
				code := radius.CodeAccessReject
				if rfc2865.UserPassword_GetString(p) == "good" {
					code = radius.CodeAccessAccept
				}
				raw, _ := p.Response(code).Encode()
				c.Write(raw)
			}()
		}
	}()
	return ln.Addr().String(), ca
}

func TestRadSec(t *testing.T) {
	var conns atomic.Int32
	addr, ca := radsecServer(t, &conns)
	try := func(a *Auth, pass string) (bool, error) {
		return a.radiusCheck(context.Background(), "u", pass)
	}
	a := &Auth{Servers: []string{addr}, Protocol: "radsec", TLSCA: ca, logger: zap.NewNop()}
	if err := a.setup(); err != nil {
		t.Fatal(err)
	}
	// Every request finds the previous connection closed and must reconnect.
	for i, want := range []bool{true, false, true} {
		pass := map[bool]string{true: "good", false: "bad"}[want]
		if ok, err := try(a, pass); ok != want || err != nil {
			t.Fatalf("request %d: ok=%v err=%v", i, ok, err)
		}
	}
	if conns.Load() != 3 {
		t.Fatalf("server saw %d requests, want 3", conns.Load())
	}
	if err := a.Cleanup(); err != nil {
		t.Fatal(err)
	}

	for name, bad := range map[string]*Auth{
		"unknown CA": {Servers: []string{addr}, Protocol: "radsec"},
		"wrong name": {Servers: []string{addr}, Protocol: "radsec", TLSCA: ca, TLSServerName: "other.example"},
	} {
		bad.logger = zap.NewNop()
		if err := bad.setup(); err != nil {
			t.Fatal(err)
		}
		if ok, err := try(bad, "good"); ok || err == nil {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}
	for name, bad := range map[string]*Auth{
		"protocol":     {Servers: []string{addr}, Protocol: "tcp", Secret: "x"},
		"tls with udp": {Servers: []string{addr}, Secret: "x", TLSCA: ca},
		"no CA file":   {Servers: []string{addr}, Protocol: "radsec", TLSCA: "/nonexistent"},
	} {
		if bad.setup() == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
