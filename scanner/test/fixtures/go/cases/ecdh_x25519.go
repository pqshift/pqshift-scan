package handshake

import (
	"crypto/ecdh"
	"crypto/rand"
)

type Session struct{ shared []byte }

func Respond(peerPub []byte) (*Session, []byte, error) {
	curve := ecdh.X25519() // pqshift:expect go.crypto.ecdh
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, nil, err
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, nil, err
	}
	return &Session{shared: secret}, priv.PublicKey().Bytes(), nil
}
