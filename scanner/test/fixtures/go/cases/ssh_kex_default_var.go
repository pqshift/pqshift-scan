package common

var (
	// Allowed ssh key exchanges, used by both the hub (client) and the agent (server).
	DefaultKeyExchanges = []string{"curve25519-sha256"} // pqshift:expect go.ssh.kex-classical
	// Allowed ssh macs
	DefaultMACs = []string{"hmac-sha2-256-etm@openssh.com"}
)
