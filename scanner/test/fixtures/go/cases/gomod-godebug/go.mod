module github.com/acme/gateway

go 1.24.1

godebug (
	tlsmlkem=0 // pqshift:expect go.tls.godebug-mlkem-disabled
	x509sha1=1
)

require golang.org/x/crypto v0.39.0
