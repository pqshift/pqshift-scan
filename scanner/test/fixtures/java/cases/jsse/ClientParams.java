package com.acme.payments.client;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;

public class ClientParams {
    private final SSLSocketFactory factory;

    public ClientParams(SSLSocketFactory factory) { this.factory = factory; }

    public SSLSocket open(String host, int port) throws IOException {
        SSLSocket socket = (SSLSocket) factory.createSocket(host, port);
        SSLParameters params = socket.getSSLParameters();
        params.setNamedGroups( // pqshift:expect java.jsse.named-groups
            new String[] {"x25519", "secp256r1"});
        params.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        socket.setSSLParameters(params);
        return socket;
    }
}
