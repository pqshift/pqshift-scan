package com.acme.messaging.e2e;

import javax.crypto.KeyAgreement;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

public final class SessionKeyAgreement {
    public byte[] derive(KeyPair mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519"); // pqshift:expect java.crypto.ecdh
        ka.init(mine.getPrivate());
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    public KeyPair ephemeral() throws Exception {
        // Key generation alone is not flagged; the agreement above is the use site.
        return KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    public byte[] legacyDh(KeyPair mine, PublicKey theirs) throws Exception {
        KeyAgreement dh = KeyAgreement.getInstance("DH"); // pqshift:expect java.crypto.dh
        dh.init(mine.getPrivate());
        dh.doPhase(theirs, true);
        return dh.generateSecret();
    }
}
