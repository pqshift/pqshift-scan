package mtls

import (
	"crypto/tls"
	"crypto/x509"
)

// FIPS-ish curve set mandated by the 2019 security review.
var approvedCurves = []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521}

func ServerConfig(pool *x509.CertPool, cert tls.Certificate) *tls.Config {
	return &tls.Config{
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: approvedCurves, // pqshift:expect go.tls.curve-preferences-classical
	}
}
