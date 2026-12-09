resource "google_compute_ssl_policy" "web" {
  name            = "web"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
  # pqshift:expect-next config.gcp.lb-pq-deferred
  post_quantum_key_exchange = "DEFERRED"
}
