# syntax=docker/dockerfile:1
#
# Caddy with the radius_auth directive for RouterOS containers (arm64, amd64).
#
# The build stage always runs on the build host's architecture and
# cross-compiles with Go; the runtime stage is the stock Caddy image of the same
# version with the binary replaced and has no RUN steps, so no QEMU is needed.

ARG CADDY_VERSION=2.11.9

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26-alpine AS build
ARG CADDY_VERSION
ARG TARGETOS
ARG TARGETARCH
# A newer Caddy may need a newer Go than this image has.
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go get "github.com/caddyserver/caddy/v2@v${CADDY_VERSION}" && go mod tidy
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/caddy ./cmd/caddy

FROM docker.io/library/caddy:${CADDY_VERSION}
ARG CADDY_VERSION
LABEL org.opencontainers.image.title="caddy-radius" \
      org.opencontainers.image.description="Caddy web server with HTTP Basic authentication against RADIUS (MikroTik User Manager)" \
      org.opencontainers.image.source="https://github.com/kernelorg/caddy-radius" \
      org.opencontainers.image.url="https://github.com/kernelorg/caddy-radius" \
      org.opencontainers.image.documentation="https://github.com/kernelorg/caddy-radius" \
      org.opencontainers.image.vendor="kernelorg" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0" \
      org.opencontainers.image.version="${CADDY_VERSION}"
COPY --from=build /out/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile
