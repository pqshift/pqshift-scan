package com.acme.integration.http;

import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.ssl.SSLContexts;

public class ApacheClient {
    CloseableHttpClient build() throws Exception {
        SSLConnectionSocketFactory sf = new SSLConnectionSocketFactory( // pqshift:expect java.tls.protocols-tls12-only
            SSLContexts.createDefault(),
            new String[] {"TLSv1.2"},
            null,
            SSLConnectionSocketFactory.getDefaultHostnameVerifier());
        return HttpClients.custom().setSSLSocketFactory(sf).build();
    }
}
