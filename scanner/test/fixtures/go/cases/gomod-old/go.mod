module github.com/acme/payments

go 1.22 // pqshift:expect go.runtime.no-hybrid-pq

require (
	github.com/golang-jwt/jwt/v5 v5.2.1
	golang.org/x/crypto v0.31.0
)
