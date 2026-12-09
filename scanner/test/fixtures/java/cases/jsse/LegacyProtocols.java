package com.acme.legacy;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import java.security.NoSuchAlgorithmException;

public class LegacyProtocols {
    private static final String[] PROTOCOLS = {"TLSv1.2"};

    void harden(SSLSocket socket) {
        socket.setEnabledProtocols(PROTOCOLS); // pqshift:expect java.tls.protocols-tls12-only
    }

    SSLContext context() throws NoSuchAlgorithmException {
        return SSLContext.getInstance("TLSv1.2"); // pqshift:expect java.tls.protocols-tls12-only
    }

    SSLContext modern() throws NoSuchAlgorithmException {
        return SSLContext.getInstance("TLS");
    }
}
