package license

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
)

func decryptSessionKey(priv *rsa.PrivateKey, blob []byte) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := rsa.DecryptPKCS1v15SessionKey(rand.Reader, priv, blob, key); err != nil { // pqshift:expect go.crypto.rsa-encrypt
		return nil, errors.New("license: bad session key")
	}
	return key, nil
}

func encryptLicense(pub *rsa.PublicKey, msg []byte) ([]byte, error) {
	return rsa.EncryptPKCS1v15(rand.Reader, pub, msg) // pqshift:expect go.crypto.rsa-encrypt
}
