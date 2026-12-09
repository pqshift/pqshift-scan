package com.acme.auth.tokens;

import io.jsonwebtoken.Jwts;

import java.security.PrivateKey;

class JjwtModern {
    String issue(PrivateKey key, String sub) {
        return Jwts.builder().subject(sub)
            .signWith(key, Jwts.SIG.ES256) // pqshift:expect java.jwt.ecdsa-signature
            .compact();
    }

    String hmac(javax.crypto.SecretKey key, String sub) {
        return Jwts.builder().subject(sub).signWith(key, Jwts.SIG.HS256).compact();
    }
}
