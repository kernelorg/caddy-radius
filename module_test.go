package caddyradius

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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
