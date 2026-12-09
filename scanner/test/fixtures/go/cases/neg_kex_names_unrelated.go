package docs

// A list of algorithm names for a docs table, not an SSH config: the name says nothing about kex.
var tableRows = []string{"curve25519-sha256", "ecdh-sha2-nistp256"}

var defaultKex = []string{"mlkem768x25519-sha256", "curve25519-sha256"}
