package com.acme.auth.verify;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;

import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;

public class Auth0Verifier {
    JWTVerifier rsa(RSAPublicKey pub) {
        Algorithm algorithm = Algorithm.RSA256(pub, null); // pqshift:expect java.jwt.rsa-signature
        return JWT.require(algorithm).withIssuer("acme").build();
    }

    JWTVerifier ec(ECPublicKey pub) {
        return JWT.require(Algorithm.ECDSA384(pub, null)).build(); // pqshift:expect java.jwt.ecdsa-signature
    }

    JWTVerifier hmac(String secret) {
        return JWT.require(Algorithm.HMAC256(secret)).build();
    }
}
