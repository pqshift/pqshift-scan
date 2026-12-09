package com.acme.platform.tls;

public final class HybridAlready {
    static void init() {
        // Already migrated: hybrid first, classical fallback.
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519,secp256r1");
        String groups = System.getProperty("jdk.tls.namedGroups");
        if (groups == null) {
            throw new IllegalStateException("jdk.tls.namedGroups not set");
        }
    }
}
