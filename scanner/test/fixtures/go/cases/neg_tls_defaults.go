package web

import (
	"crypto/tls"
	"net/http"
)

// Leave CurvePreferences nil: Go 1.24+ offers X25519MLKEM768 by default.
func Server(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:    addr,
		Handler: h,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
		},
	}
}
