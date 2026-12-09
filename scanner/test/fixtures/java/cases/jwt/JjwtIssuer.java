package com.acme.auth.tokens;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

import java.security.PrivateKey;
import java.util.Date;

public class JjwtIssuer {
    private final PrivateKey signingKey;

    public JjwtIssuer(PrivateKey signingKey) { this.signingKey = signingKey; }

    public String issue(String subject) {
        return Jwts.builder()
            .setSubject(subject)
            .setIssuedAt(new Date())
            .signWith(signingKey, SignatureAlgorithm.RS256) // pqshift:expect java.jwt.rsa-signature
            .compact();
    }
}
