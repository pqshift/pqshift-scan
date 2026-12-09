package tlsutil

import "crypto/tls"

func Base() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}

// WithPQ upgrades the base config to prefer hybrid post-quantum key exchange.
func WithPQ(c *tls.Config) *tls.Config {
	c = c.Clone()
	c.CurvePreferences = append([]tls.CurveID{tls.X25519MLKEM768}, c.CurvePreferences...)
	return c
}
