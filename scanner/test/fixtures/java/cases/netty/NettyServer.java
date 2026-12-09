package com.acme.edge.netty;

import io.netty.handler.ssl.OpenSslContextOption;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;

import java.io.File;

public final class NettyServer {
    SslContext legacy(File cert, File key) throws Exception {
        return SslContextBuilder.forServer(cert, key)
            .sslProvider(SslProvider.OPENSSL)
            .protocols("TLSv1.2") // pqshift:expect java.tls.protocols-tls12-only
            .option(OpenSslContextOption.GROUPS, new String[] {"X25519", "P-256"}) // pqshift:expect java.netty.groups-classical
            .build();
    }

    SslContext hybrid(File cert, File key) throws Exception {
        return SslContextBuilder.forServer(cert, key)
            .sslProvider(SslProvider.OPENSSL)
            .protocols("TLSv1.3", "TLSv1.2")
            .option(OpenSslContextOption.GROUPS, new String[] {"X25519MLKEM768", "X25519", "P-256"})
            .build();
    }
}
