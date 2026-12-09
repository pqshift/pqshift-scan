package bootstrap

import (
	"crypto/tls"
	"os"
)

func init() {
	// Some customer proxies choke on hybrid key shares.
	if os.Getenv("LEGACY_PROXY") != "" {
		os.Setenv("GODEBUG", "tlsmlkem=0") // pqshift:expect go.tls.godebug-mlkem-disabled
	}
	_ = tls.VersionTLS13
}
