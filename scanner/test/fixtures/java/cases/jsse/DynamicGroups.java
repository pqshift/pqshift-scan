package com.acme.config;

import javax.net.ssl.SSLParameters;

/** Groups come from runtime config: not statically resolvable, so not flagged. */
public class DynamicGroups {
    private final AppConfig config;

    DynamicGroups(AppConfig config) { this.config = config; }

    void apply(SSLParameters params) {
        params.setNamedGroups(config.getTlsGroups().toArray(new String[0]));
        System.setProperty("jdk.tls.namedGroups", System.getenv("TLS_GROUPS"));
    }
}
