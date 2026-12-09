pub fn add(a: u32, b: u32) -> u32 { a + b }

#[cfg(test)]
mod tests {
    #[test]
    fn handshake() {
        // pqshift:expect-next rust.rustls.ring-provider
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}
