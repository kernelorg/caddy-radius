// Command caddy is stock Caddy plus the radius_auth and webdav directives.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/kernelorg/caddy-radius"
	_ "github.com/mholt/caddy-webdav"
)

func main() {
	caddycmd.Main()
}
