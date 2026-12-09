package sealedbox

import (
	"crypto/rand"

	"golang.org/x/crypto/nacl/box"
)

func Seal(msg []byte, recipient *[32]byte) ([]byte, error) {
	return box.SealAnonymous(nil, msg, recipient, rand.Reader) // pqshift:expect go.crypto.ecdh
}
