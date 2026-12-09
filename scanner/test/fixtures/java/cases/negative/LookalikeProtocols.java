package com.acme.rpc;

import java.util.List;

/** Methods named protocols()/setProtocols() on non-TLS types with non-TLS values. */
public class LookalikeProtocols {
    void configure(ServerBuilder builder, Http2Settings http) {
        builder.protocols("h2", "http/1.1");
        http.setProtocols(List.of("HTTP_2", "HTTP_1_1"));
        builder.setEnabledProtocols(new String[] {"grpc"});
    }
}
