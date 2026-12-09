resource "google_compute_ssl_policy" "api" {
  name                      = "api"
  post_quantum_key_exchange = "ENABLED"
}
