package defaults

var (
	// FIPSKEXAlgorithms is the list of key exchange algorithms used when FIPS mode is on.
	FIPSKEXAlgorithms = []string{ // pqshift:expect go.ssh.kex-fips-classical
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
	}
)
