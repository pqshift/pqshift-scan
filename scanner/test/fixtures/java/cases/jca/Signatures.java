package com.acme.release.signing;

import java.security.PrivateKey;
import java.security.Signature;

public class Signatures {
    byte[] signRsa(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA"); // pqshift:expect java.crypto.rsa-signature
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    byte[] signEc(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // pqshift:expect java.crypto.ecdsa-signature
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    byte[] signEd(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("Ed25519"); // pqshift:expect java.crypto.ecdsa-signature
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    byte[] signPq(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("ML-DSA-65");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }
}
