package com.acme.batch;

public class ClientProtocolsProperty {
    public static void main(String[] args) {
        System.setProperty("jdk.tls.client.protocols", "TLSv1.2"); // pqshift:expect java.tls.protocols-tls12-only
        System.setProperty("https.protocols", "TLSv1.2,TLSv1.3");
        System.setProperty("javax.net.ssl.trustStore", "/etc/pki/truststore.jks");
        Runner.run(args);
    }
}
