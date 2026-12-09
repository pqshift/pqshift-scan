fn main() {
    // rustls::crypto::ring::default_provider() used to be here
    rustls::crypto::aws_lc_rs::default_provider().install_default().unwrap();
}
