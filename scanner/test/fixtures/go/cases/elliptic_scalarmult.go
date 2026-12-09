package legacyecies

import (
	"crypto/elliptic"
	"math/big"
)

// sharedX is the hand-rolled ECIES from 2017 used by the device firmware protocol.
func sharedX(priv []byte, px, py *big.Int) []byte {
	x, _ := elliptic.P256().ScalarMult(px, py, priv) // pqshift:expect go.crypto.ecdh
	return x.Bytes()
}
