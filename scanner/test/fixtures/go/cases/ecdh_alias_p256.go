package pairing

import (
	stdecdh "crypto/ecdh"
	"crypto/rand"
)

func NewPairingKey() (*stdecdh.PrivateKey, error) {
	return stdecdh.P256().GenerateKey(rand.Reader) // pqshift:expect go.crypto.ecdh
}
