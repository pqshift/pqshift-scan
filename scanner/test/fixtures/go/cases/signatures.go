package release

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func SignManifest(k *ecdsa.PrivateKey, manifest []byte) ([]byte, error) {
	d := sha256.Sum256(manifest)
	return ecdsa.SignASN1(rand.Reader, k, d[:]) // pqshift:expect go.crypto.signature
}

func SignBlob(k ed25519.PrivateKey, blob []byte) []byte {
	return ed25519.Sign(k, blob) // pqshift:expect go.crypto.signature
}

func SignLegacy(k *rsa.PrivateKey, msg []byte) ([]byte, error) {
	d := sha256.Sum256(msg)
	return rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], nil) // pqshift:expect go.crypto.rsa-signature
}
