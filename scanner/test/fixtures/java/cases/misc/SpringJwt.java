package com.acme.resource;

import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.security.interfaces.RSAPublicKey;

class SpringJwt {
    JwtDecoder decoder(RSAPublicKey key) {
        return NimbusJwtDecoder.withPublicKey(key)
            .signatureAlgorithm(SignatureAlgorithm.RS512) // pqshift:expect java.jwt.rsa-signature
            .build();
    }
}
