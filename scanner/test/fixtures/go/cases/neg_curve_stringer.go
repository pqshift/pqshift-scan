package metrics

import "crypto/tls"

// GroupName labels the negotiated key exchange group for the TLS dashboard.
func GroupName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "x25519mlkem768"
	case tls.X25519:
		return "x25519"
	case tls.CurveP256:
		return "p256"
	}
	return id.String()
}
