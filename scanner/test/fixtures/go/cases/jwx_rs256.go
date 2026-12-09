package idp

import (
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func Sign(tok jwt.Token, key jwk.Key) ([]byte, error) {
	return jwt.Sign(tok, jwt.WithKey(jwa.RS256, key)) // pqshift:expect go.jwt.classical-signing
}
