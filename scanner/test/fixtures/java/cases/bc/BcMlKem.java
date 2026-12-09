package com.acme.archive.pq;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.engines.AESEngine;

import java.security.SecureRandom;

/** Bouncy Castle ML-KEM and AES only: post-quantum / symmetric, nothing to flag. */
public class BcMlKem {
    SecretWithEncapsulation encap(MLKEMPublicKeyParameters pub) {
        MLKEMGenerator gen = new MLKEMGenerator(new SecureRandom());
        return gen.generateEncapsulated(pub);
    }

    AESEngine aes() {
        return new AESEngine();
    }
}
