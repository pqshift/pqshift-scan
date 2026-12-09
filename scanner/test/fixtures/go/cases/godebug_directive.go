// Workaround for the Fortinet middlebox that drops large ClientHellos (INC-4821).
//go:debug tlsmlkem=0 // pqshift:expect go.tls.godebug-mlkem-disabled

package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	log.Fatal(http.ListenAndServe(":8080", nil))
}
