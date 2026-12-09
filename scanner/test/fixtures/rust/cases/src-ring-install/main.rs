fn main() {
    // pqshift:expect-next rust.rustls.ring-provider
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("install ring");
}
