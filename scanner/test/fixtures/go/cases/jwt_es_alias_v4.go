package session

import (
	"crypto/ecdsa"

	jwtlib "github.com/golang-jwt/jwt/v4"
)

func Mint(key *ecdsa.PrivateKey, claims jwtlib.MapClaims) (string, error) {
	t := jwtlib.NewWithClaims(jwtlib.SigningMethodES256, claims) // pqshift:expect go.jwt.classical-signing
	return t.SignedString(key)
}
