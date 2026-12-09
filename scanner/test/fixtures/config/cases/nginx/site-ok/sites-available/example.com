server {
    listen 443 ssl;
    server_name example.com;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    # ssl_ecdh_curve secp384r1;  (old setting)
    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
}
