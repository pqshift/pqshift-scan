package tlsutil

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func testCurves() []tls.CurveID {
	return []tls.CurveID{tls.CurveP256}
}

func TestPinnedServer(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{CurvePreferences: testCurves()} // pqshift:expect go.tls.curve-preferences-classical
	srv.TLS.MaxVersion = tls.VersionTLS12 // pqshift:expect go.tls.max-version-below-13
	srv.StartTLS()
	defer srv.Close()
}
