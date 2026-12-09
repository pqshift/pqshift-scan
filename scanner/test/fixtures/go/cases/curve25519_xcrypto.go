package noiseish

import (
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

func keypair() (priv, pub []byte, err error) {
	priv = make([]byte, curve25519.ScalarSize)
	if _, err = rand.Read(priv); err != nil {
		return nil, nil, err
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint) // pqshift:expect go.crypto.ecdh
	return priv, pub, err
}

func dh(priv, peer []byte) ([]byte, error) {
	return curve25519.X25519(priv, peer) // pqshift:expect go.crypto.ecdh
}
