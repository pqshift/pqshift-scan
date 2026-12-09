package csrf

import "github.com/golang-jwt/jwt/v5"

func Token(secret []byte, sid string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sid": sid}).SignedString(secret)
}
