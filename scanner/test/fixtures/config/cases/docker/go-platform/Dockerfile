ARG BUILDPLATFORM
# pqshift:expect-next config.docker.go-runtime-old
FROM --platform=$BUILDPLATFORM golang:1.23.4-bookworm@sha256:2e83858ea4c8b3d8b2b8a9e2b4bd2d3a1b1fb39c8d8c4ad8a0d7e7f3c6a1b2c3 AS builder
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY . .
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /out/proxy ./cmd/proxy

# The final image is Debian bookworm, but a Go binary does not use the system OpenSSL.
FROM debian:bookworm-slim
COPY --from=builder /out/proxy /usr/bin/proxy
ENTRYPOINT ["/usr/bin/proxy"]
