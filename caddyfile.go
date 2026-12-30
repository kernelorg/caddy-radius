package caddyradius

import (
	"strconv"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("radius_auth", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("radius_auth", httpcaddyfile.Before, "basic_auth")
}

// parseCaddyfile parses:
//
//	radius_auth [<matcher>] {
//		server            <host:port>...
//		secret            <secret>
//		protocol          udp|radsec
//		tls_ca            <file>
//		tls_cert          <cert-file> <key-file>
//		tls_server_name   <name>
//		nas_identifier    <id>
//		require_filter_id <value>
//		user              <name> <bcrypt-hash>
//		cache             <duration>|off
//		max_failures      <count> <window>
//		realm             <realm>
//	}
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next() // directive name
	if h.NextArg() {
		return nil, h.ArgErr()
	}
	a := Auth{Users: map[string]string{}}
	for h.NextBlock(0) {
		key := h.Val()
		args := h.RemainingArgs()
		want := 1
		switch key {
		case "server":
			if len(args) == 0 {
				return nil, h.ArgErr()
			}
			a.Servers = append(a.Servers, args...)
			continue
		case "user", "max_failures", "tls_cert":
			want = 2
		}
		if len(args) != want || args[0] == "" {
			return nil, h.ArgErr()
		}
		switch key {
		case "secret":
			a.Secret = args[0]
		case "protocol":
			a.Protocol = args[0]
		case "tls_ca":
			a.TLSCA = args[0]
		case "tls_cert":
			a.TLSCert, a.TLSKey = args[0], args[1]
		case "tls_server_name":
			a.TLSServerName = args[0]
		case "nas_identifier":
			a.NASIdentifier = args[0]
		case "require_filter_id":
			a.RequireFilterID = args[0]
		case "realm":
			a.Realm = args[0]
		case "user":
			if _, dup := a.Users[args[0]]; dup {
				return nil, h.Errf("duplicate user %q", args[0])
			}
			a.Users[args[0]] = args[1]
		case "cache":
			if args[0] == "off" {
				a.CacheTTL = -1
				continue
			}
			d, err := caddy.ParseDuration(args[0])
			if err != nil || d <= 0 {
				return nil, h.Errf("cache: bad duration %q", args[0])
			}
			a.CacheTTL = caddy.Duration(d)
		case "max_failures":
			n, err := strconv.Atoi(args[0])
			if err != nil || n <= 0 {
				return nil, h.Errf("max_failures: bad count %q", args[0])
			}
			d, err := caddy.ParseDuration(args[1])
			if err != nil || d <= 0 {
				return nil, h.Errf("max_failures: bad window %q", args[1])
			}
			a.MaxFailures, a.FailureWindow = n, caddy.Duration(d)
		default:
			return nil, h.Errf("unknown option %q", key)
		}
	}
	return caddyauth.Authentication{
		ProvidersRaw: caddy.ModuleMap{"radius": caddyconfig.JSON(a, nil)},
	}, nil
}
