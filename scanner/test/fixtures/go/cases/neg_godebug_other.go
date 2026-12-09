//go:debug x509sha1=1
//go:debug tlssecpmlkem=0

package main

import "crypto/tls"

func main() {
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
}
