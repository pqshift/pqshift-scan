package server

import (
	ctls "crypto/tls"
	"net/http"
)

func ListenAndServe(addr string, h http.Handler, cert ctls.Certificate) error {
	srv := &http.Server{
		Addr:    addr,
		Handler: h,
		TLSConfig: &ctls.Config{
			Certificates:     []ctls.Certificate{cert},
			CurvePreferences: []ctls.CurveID{ctls.CurveP256, ctls.CurveP384}, // pqshift:expect go.tls.curve-preferences-classical
		},
	}
	return srv.ListenAndServeTLS("", "")
}
