package deploy

import (
	"time"

	"golang.org/x/crypto/ssh"
)

func clientConfig(user string, signer ssh.Signer, hk ssh.HostKeyCallback) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk,
		Timeout:         10 * time.Second,
		Config: ssh.Config{
			KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}, // pqshift:expect go.ssh.kex-classical
			Ciphers:      []string{"aes256-gcm@openssh.com"},
		},
	}
}
