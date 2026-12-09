package jwe

import (
	"crypto/rsa"

	"github.com/go-jose/go-jose/v4"
)

func EncryptForPartner(pub *rsa.PublicKey, payload []byte) (string, error) {
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{
		Algorithm: jose.RSA_OAEP_256, // pqshift:expect go.crypto.rsa-encrypt
		Key:       pub,
	}, nil)
	if err != nil {
		return "", err
	}
	obj, err := enc.Encrypt(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}
