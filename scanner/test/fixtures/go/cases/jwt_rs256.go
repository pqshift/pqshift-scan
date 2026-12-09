package auth

import (
	"crypto/rsa"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func Issue(key *rsa.PrivateKey, sub string) (string, error) {
	claims := jwt.RegisteredClaims{Subject: sub, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key) // pqshift:expect go.jwt.classical-signing
}

func Verify(pub *rsa.PublicKey, tok string) (*jwt.Token, error) {
	return jwt.Parse(tok, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok { // pqshift:expect go.jwt.classical-signing
			return nil, fmt.Errorf("unexpected alg %v", t.Header["alg"])
		}
		return pub, nil
	})
}
