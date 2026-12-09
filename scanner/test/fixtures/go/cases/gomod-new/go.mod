module github.com/acme/api

go 1.26.0

toolchain go1.26.1

godebug tlssecpmlkem=0

require (
	github.com/go-jose/go-jose/v4 v4.0.5
	golang.org/x/crypto v0.43.0
)
