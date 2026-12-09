package agree

import (
	"crypto/ecdh"
	"crypto/x509"
	"errors"
)

// Derive runs ECDH with a key loaded from the service's PKCS#8 file.
func Derive(pkcs8 []byte, peer *ecdh.PublicKey) ([]byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(*ecdh.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDH key")
	}
	return priv.ECDH(peer) // pqshift:expect go.crypto.ecdh
}
