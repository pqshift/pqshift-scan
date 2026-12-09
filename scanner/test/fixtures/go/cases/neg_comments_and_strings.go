package docs

import (
	"crypto/tls"
	"fmt"
)

// Migration notes:
//   - we used to call rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil) here
//   - CurvePreferences: []tls.CurveID{tls.X25519} was removed in PR #812
//   - jwt.SigningMethodRS256 tokens are no longer issued
func Explain(c *tls.Config) string {
	return fmt.Sprintf("CurvePreferences=%v (set to tls.CurveP256 to break PQ), ecdh.X25519() not used", c.CurvePreferences)
}
