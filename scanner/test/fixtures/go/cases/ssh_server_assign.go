package sftpd

import "golang.org/x/crypto/ssh"

var serverKex = []string{ // pqshift:expect go.ssh.kex-classical
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp384",
}

func newServerConfig(hostKey ssh.Signer) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{NoClientAuth: false}
	cfg.AddHostKey(hostKey)
	cfg.KeyExchanges = serverKex
	return cfg
}
