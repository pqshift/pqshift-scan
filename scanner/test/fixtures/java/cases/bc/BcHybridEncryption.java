package com.acme.archive.crypto;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

public class BcHybridEncryption {
    public byte[] wrapKey(byte[] key, AsymmetricKeyParameter pub) throws Exception {
        AsymmetricBlockCipher oaep = new OAEPEncoding(new RSAEngine(), new SHA256Digest()); // pqshift:expect java.crypto.rsa-encrypt
        oaep.init(true, pub);
        return oaep.processBlock(key, 0, key.length);
    }

    public byte[] agree(X25519PrivateKeyParameters priv, X25519PublicKeyParameters pub) {
        X25519Agreement agreement = new X25519Agreement(); // pqshift:expect java.crypto.ecdh
        agreement.init(priv);
        byte[] secret = new byte[agreement.getAgreementSize()];
        agreement.calculateAgreement(pub, secret, 0);
        return secret;
    }
}
