package com.acme.legacy;

import javax.net.ssl.SSLEngine;

final class CipherSuites {
    static void restrict(SSLEngine engine) {
        engine.setEnabledCipherSuites(new String[] { // pqshift:expect java.tls.ciphers-no-tls13
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        });
    }

    static void modern(SSLEngine engine) {
        engine.setEnabledCipherSuites(new String[] {
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        });
    }
}
