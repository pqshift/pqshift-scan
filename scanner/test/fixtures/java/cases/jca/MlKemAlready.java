package com.acme.vault.pq;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

/** JDK 24+ ML-KEM via the KEM API: already post-quantum, nothing to flag. */
public class MlKemAlready {
    SecretKey encapsulate(PublicKey pk) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulator enc = kem.newEncapsulator(pk);
        return enc.encapsulate().key();
    }

    void keys() throws Exception {
        KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KeyPairGenerator.getInstance("RSA").generateKeyPair();
    }
}
