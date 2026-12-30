// Package caddyradius is a Caddy HTTP authentication provider that checks
// Basic credentials against a RADIUS server (RFC 2865, PAP), with optional
// local bcrypt users and a required Filter-Id.
package caddyradius

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
)

func init() {
	caddy.RegisterModule(Auth{})
}

// Auth is the http.authentication.providers.radius module.
type Auth struct {
	// RADIUS servers (host:port), tried in order until one answers.
	// Placeholders are expanded here, in Secret and in RequireFilterID.
	Servers []string `json:"servers"`
	// Shared secret, usually {env.X} or {file./path}. Not used with radsec.
	Secret string `json:"secret,omitempty"`
	// "udp" (default) or "radsec" (RADIUS over TLS, RFC 6614).
	Protocol string `json:"protocol,omitempty"`
	// radsec: CA bundle (PEM) of the server; empty means the system roots.
	TLSCA string `json:"tls_ca,omitempty"`
	// radsec: client certificate and key (PEM).
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
	// radsec: name expected in the server certificate. Default: the server host.
	TLSServerName string `json:"tls_server_name,omitempty"`
	// NAS-Identifier attribute. Default "caddy".
	NASIdentifier string `json:"nas_identifier,omitempty"`
	// If set, Access-Accept must carry a Filter-Id with exactly this value.
	RequireFilterID string `json:"require_filter_id,omitempty"`
	// Local users (name -> bcrypt hash). These names are never sent to RADIUS.
	Users map[string]string `json:"users,omitempty"`
	// How long a successful check is remembered. Default 1m, negative disables.
	CacheTTL caddy.Duration `json:"cache_ttl,omitempty"`
	// Failed attempts per client IP within FailureWindow before the IP is
	// refused. Defaults: 10 per 1m.
	MaxFailures   int            `json:"max_failures,omitempty"`
	FailureWindow caddy.Duration `json:"failure_window,omitempty"`
	// Realm of the WWW-Authenticate header. Default "restricted".
	Realm string `json:"realm,omitempty"`

	logger *zap.Logger
	*state
}

// state is behind a pointer so that Auth itself can be copied and marshalled.
type state struct {
	key      []byte
	radsec   map[string]*radsecConn // nil with udp
	mu       sync.Mutex
	cache    map[[sha256.Size]byte]time.Time
	failures map[string]failure
}

type failure struct {
	count int
	since time.Time
}

// CaddyModule returns the module information.
func (Auth) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.authentication.providers.radius",
		New: func() caddy.Module { return new(Auth) },
	}
}

// Provision expands placeholders and applies defaults.
func (a *Auth) Provision(ctx caddy.Context) error {
	a.logger = ctx.Logger()
	if err := a.expand(caddy.NewReplacer()); err != nil {
		return err
	}
	return a.setup()
}

// expand replaces placeholders. A Filter-Id that is configured but expands to
// nothing is an error: otherwise the group check would silently disappear.
func (a *Auth) expand(repl *caddy.Replacer) error {
	a.Secret = repl.ReplaceKnown(a.Secret, "")
	for i, s := range a.Servers {
		a.Servers[i] = repl.ReplaceKnown(s, "")
	}
	if a.RequireFilterID != "" {
		if a.RequireFilterID = repl.ReplaceKnown(a.RequireFilterID, ""); a.RequireFilterID == "" {
			return errors.New("require_filter_id is empty")
		}
	}
	return nil
}

func (a *Auth) setup() error {
	if len(a.Servers) == 0 {
		return errors.New("at least one RADIUS server is required")
	}
	for _, s := range a.Servers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			return fmt.Errorf("server %q: %w", s, err)
		}
	}
	var conns map[string]*radsecConn
	switch a.Protocol {
	case "", "udp":
		if a.TLSCA != "" || a.TLSCert != "" || a.TLSKey != "" || a.TLSServerName != "" {
			return errors.New("tls options need protocol radsec")
		}
		if a.Secret == "" {
			return errors.New("RADIUS secret is empty")
		}
	case "radsec":
		conns = make(map[string]*radsecConn)
		for _, s := range a.Servers {
			cfg, err := a.tlsConfig(s)
			if err != nil {
				return fmt.Errorf("radsec: %w", err)
			}
			conns[s] = &radsecConn{addr: s, tls: cfg}
		}
	default:
		return fmt.Errorf("unknown protocol %q, expected udp or radsec", a.Protocol)
	}
	for name, hash := range a.Users {
		if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return fmt.Errorf("user %q: not a bcrypt hash: %w", name, err)
		}
	}
	if a.NASIdentifier == "" {
		a.NASIdentifier = "caddy"
	}
	if a.Realm == "" {
		a.Realm = "restricted"
	}
	if a.CacheTTL == 0 {
		a.CacheTTL = caddy.Duration(time.Minute)
	}
	if a.MaxFailures <= 0 {
		a.MaxFailures = 10
	}
	if a.FailureWindow <= 0 {
		a.FailureWindow = caddy.Duration(time.Minute)
	}
	a.state = &state{key: make([]byte, 32), radsec: conns}
	if _, err := rand.Read(a.key); err != nil {
		return err
	}
	a.cache = make(map[[sha256.Size]byte]time.Time)
	a.failures = make(map[string]failure)
	return nil
}

// Cleanup closes the RadSec connections when the config is unloaded.
func (a *Auth) Cleanup() error {
	if a.state != nil {
		for _, c := range a.radsec {
			c.close()
		}
	}
	return nil
}

// Authenticate implements caddyauth.Authenticator.
func (a *Auth) Authenticate(w http.ResponseWriter, r *http.Request) (caddyauth.User, bool, error) {
	name, pass, ok := r.BasicAuth()
	if !ok || name == "" || pass == "" {
		return a.deny(w)
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if a.blocked(ip) {
		a.logger.Warn("too many failures", zap.String("remote_ip", ip), zap.String("user", name))
		return a.deny(w)
	}
	ok, err = a.check(r.Context(), name, pass)
	if err != nil {
		// No answer from RADIUS is not the user's failure: don't count it.
		a.logger.Error("RADIUS check failed", zap.String("user", name), zap.Error(err))
		return a.deny(w)
	}
	if !ok {
		a.fail(ip)
		a.logger.Info("rejected", zap.String("remote_ip", ip), zap.String("user", name))
		return a.deny(w)
	}
	return caddyauth.User{ID: name}, true, nil
}

func (a *Auth) deny(w http.ResponseWriter) (caddyauth.User, bool, error) {
	w.Header().Set("WWW-Authenticate", "Basic realm="+strconv.Quote(a.Realm))
	return caddyauth.User{}, false, nil
}

func (a *Auth) check(ctx context.Context, name, pass string) (bool, error) {
	// Length prefix keeps (name, pass) pairs unambiguous.
	mac := hmac.New(sha256.New, a.key)
	fmt.Fprintf(mac, "%d:%s%s", len(name), name, pass)
	var id [sha256.Size]byte
	mac.Sum(id[:0])

	a.mu.Lock()
	until := a.cache[id]
	a.mu.Unlock()
	if time.Now().Before(until) {
		return true, nil
	}

	if hash, local := a.Users[name]; local {
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) != nil {
			return false, nil
		}
	} else if ok, err := a.radiusCheck(ctx, name, pass); !ok || err != nil {
		return false, err
	}

	if ttl := time.Duration(a.CacheTTL); ttl > 0 {
		now := time.Now()
		a.mu.Lock()
		for k, t := range a.cache {
			if now.After(t) {
				delete(a.cache, k)
			}
		}
		a.cache[id] = now.Add(ttl)
		a.mu.Unlock()
	}
	return true, nil
}

func (a *Auth) blocked(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.failures[ip]
	return ok && time.Since(f.since) < time.Duration(a.FailureWindow) && f.count >= a.MaxFailures
}

func (a *Auth) fail(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	window := time.Duration(a.FailureWindow)
	for k, f := range a.failures {
		if time.Since(f.since) >= window {
			delete(a.failures, k)
		}
	}
	f := a.failures[ip]
	if f.count == 0 {
		f.since = time.Now()
	}
	f.count++
	a.failures[ip] = f
}

var (
	_ caddy.Provisioner       = (*Auth)(nil)
	_ caddy.CleanerUpper      = (*Auth)(nil)
	_ caddyauth.Authenticator = (*Auth)(nil)
)
