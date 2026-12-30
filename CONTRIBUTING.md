# Contributing

Issues and pull requests are welcome.

Problems in Caddy itself belong to [Caddy](https://github.com/caddyserver/caddy).
Open an issue here when the problem is in `radius_auth`, the image, the build or
the RouterOS setup described in the README.

## Reporting a problem

Use the issue templates. Include the RouterOS version and board, the
architecture, the image tag and the relevant part of the container log
(`/log/print where topics~"container"`). Remove secrets, passwords and public
addresses you do not want to publish.

## Pull requests

- One change per pull request, with a short description of why.
- Update all four README files (`README.md`, `README.ru.md`, `README.uk.md`,
  `README.pl.md`) when behaviour or settings change.

## Local check

```
go vet ./... && go test ./...
docker buildx build --platform linux/amd64 --build-arg CADDY_VERSION=2.11.9 -t caddy-radius:test --load .
test/smoke.sh caddy-radius:test
```

CI runs the same checks on every pull request.
