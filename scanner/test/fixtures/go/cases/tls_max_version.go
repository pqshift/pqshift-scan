package legacy

import (
	"crypto/tls"
	"net"
)

// DialLegacyBroker talks to the on-prem broker, which misbehaved with TLS 1.3 in 2020.
func DialLegacyBroker(addr string) (net.Conn, error) {
	return tls.Dial("tcp", addr, &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12, // pqshift:expect go.tls.max-version-below-13
		ServerName: "broker.internal",
	})
}
