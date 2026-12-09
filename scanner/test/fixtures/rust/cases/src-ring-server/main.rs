use std::sync::Arc;

fn server() -> rustls::ServerConfig {
    // pqshift:expect-next rust.rustls.ring-provider
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![], todo!())
        .unwrap()
}
