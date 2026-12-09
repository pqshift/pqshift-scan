package com.acme.gateway;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

class ServerParamsHybrid {
    private static final String[] GROUPS = {"X25519MLKEM768", "x25519", "secp256r1"};

    void tune(SSLEngine engine) {
        SSLParameters p = engine.getSSLParameters();
        p.setNamedGroups(GROUPS);
        p.setProtocols(new String[] {"TLSv1.3"});
        engine.setSSLParameters(p);
    }
}
