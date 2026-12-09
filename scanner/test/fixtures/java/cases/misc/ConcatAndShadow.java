package com.acme.misc;

import java.util.Arrays;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

public class ConcatAndShadow {
    private static final String BASE = "x25519,";
    private static final String GROUPS = BASE + "secp256r1";

    void groups() {
        System.setProperty("jdk.tls.namedGroups", GROUPS); // pqshift:expect java.jsse.named-groups
    }

    void listProtocols(SSLSocket s) {
        s.setEnabledProtocols(Arrays.asList("TLSv1.2").toArray(new String[0])); // pqshift:expect java.tls.protocols-tls12-only
    }

    void shadowed(SSLParameters p, boolean modern) {
        if (modern) {
            String[] protocols = {"TLSv1.3"};
            p.setProtocols(protocols);
        } else {
            String[] protocols = {"TLSv1.3", "TLSv1.2"};
            p.setProtocols(protocols);
        }
    }
}
