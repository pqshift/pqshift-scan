package cache

import (
	"context"
	"strings"
)

// Config for the in-house cache client; nothing to do with crypto/tls.
type Config struct {
	CurvePreferences []string
	MaxVersion       int
	KeyExchanges     []string
}

type envelope struct{}

func (envelope) EncryptOAEP(b []byte) []byte { return b }
func (envelope) ECDH(peer string) string    { return strings.ToUpper(peer) }

func Run(ctx context.Context) {
	c := Config{CurvePreferences: []string{"X25519", "CurveP256"}, MaxVersion: 12, KeyExchanges: []string{"curve25519-sha256"}}
	c.CurvePreferences = []string{"P-256"}
	var e envelope
	_ = e.EncryptOAEP(nil)
	_ = e.ECDH("peer")
	_ = ctx
}
