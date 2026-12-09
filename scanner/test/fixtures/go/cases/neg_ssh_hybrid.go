package bastion

import "golang.org/x/crypto/ssh"

func cfg(signer ssh.Signer, hk ssh.HostKeyCallback) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "deploy",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk,
		Config: ssh.Config{
			KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
		},
	}
}
