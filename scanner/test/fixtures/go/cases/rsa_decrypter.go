package vault

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

// Unseal uses a crypto.Decrypter (often an HSM-backed key) to unwrap the root key.
func Unseal(d crypto.Decrypter, sealed []byte) ([]byte, error) {
	return d.Decrypt(rand.Reader, sealed, &rsa.OAEPOptions{Hash: crypto.SHA256}) // pqshift:expect go.crypto.rsa-encrypt
}
