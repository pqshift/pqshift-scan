package keywrap

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// WrapDEK encrypts a data-encryption key for the KMS escrow service.
func WrapDEK(pub *rsa.PublicKey, dek []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dek, []byte("dek")) // pqshift:expect go.crypto.rsa-encrypt
}

func UnwrapDEK(priv *rsa.PrivateKey, wrapped []byte) ([]byte, error) {
	return rsa.DecryptOAEP( // pqshift:expect go.crypto.rsa-encrypt
		sha256.New(),
		rand.Reader,
		priv,
		wrapped,
		[]byte("dek"),
	)
}
