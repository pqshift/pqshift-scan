use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::CryptoProvider;

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        // pqshift:expect-next rust.rustls.kx-groups-classical
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
        ..default_provider()
    }
}
