package com.acme.platform.tls;

import javax.net.ssl.SSLContext;

public final class TlsBootstrap {
    private static final String CLASSICAL_GROUPS = "x25519,secp256r1,secp384r1";

    private TlsBootstrap() {}

    public static void configure() {
        // Restrict key exchange to the curves our HSM-backed LB supports.
        System.setProperty("jdk.tls.namedGroups", CLASSICAL_GROUPS); // pqshift:expect java.jsse.named-groups
    }
}
