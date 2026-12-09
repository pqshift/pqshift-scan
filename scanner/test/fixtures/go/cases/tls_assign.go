package proxy

import "crypto/tls"

func hardened(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	cfg.MinVersion = tls.VersionTLS12
	cfg.CurvePreferences = []tls.CurveID{tls.X25519} // pqshift:expect go.tls.curve-preferences-classical
	cfg.PreferServerCipherSuites = true
	return cfg
}
