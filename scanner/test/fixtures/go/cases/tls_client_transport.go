package httpclient

import (
	"crypto/tls"
	"net/http"
	"time"
)

// New returns an HTTP client tuned for our upstream API gateway.
func New() *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{ // pqshift:expect go.tls.curve-preferences-classical
				tls.X25519,
				tls.CurveP256,
			},
		},
		IdleConnTimeout: 90 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}
