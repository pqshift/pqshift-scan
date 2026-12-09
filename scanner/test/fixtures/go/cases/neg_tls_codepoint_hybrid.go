package compat

import ctls "crypto/tls"

// 0x11ec is X25519MLKEM768; spelled as a codepoint so this builds with older linters.
var curves = []ctls.CurveID{ctls.CurveID(0x11ec), ctls.X25519}

func cfg() *ctls.Config { return &ctls.Config{CurvePreferences: curves} }
