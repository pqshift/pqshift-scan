package com.acme.auth.jose;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;

public class NimbusJose {
    JWSHeader signingHeader(String kid) {
        return new JWSHeader.Builder(JWSAlgorithm.PS256) // pqshift:expect java.jwt.rsa-signature
            .keyID(kid)
            .build();
    }

    JWEHeader encryptionHeader() {
        return new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM); // pqshift:expect java.jwt.jwe-rsa
    }

    JWEHeader ecdhHeader() {
        return new JWEHeader(JWEAlgorithm.ECDH_ES_A256KW, EncryptionMethod.A256GCM); // pqshift:expect java.jwt.jwe-ecdh
    }

    JWSHeader hmac() {
        return new JWSHeader(JWSAlgorithm.HS512);
    }
}
