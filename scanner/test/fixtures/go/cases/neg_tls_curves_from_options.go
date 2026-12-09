package client

import "crypto/tls"

type Options struct {
	// Curves overrides the TLS key exchange groups; nil keeps Go's defaults (hybrid PQ on 1.24+).
	Curves []tls.CurveID
}

func tlsConfig(o Options) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: o.Curves}
}
