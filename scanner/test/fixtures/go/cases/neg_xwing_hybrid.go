package xwing

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
)

// Encapsulate implements X-Wing: ML-KEM-768 combined with X25519.
func Encapsulate(pkM *mlkem.EncapsulationKey768, pkX []byte) (ss, ct []byte, err error) {
	ssM, ctM := pkM.Encapsulate()
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(eph.PublicKey().Bytes())
	h.Write(pkX)
	return h.Sum(nil), append(ctM, eph.PublicKey().Bytes()...), nil
}
