package com.acme.ledger.crypto;

import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.crypto.digests.SHA256Digest;

import java.math.BigInteger;

final class BcEcdhSigner {
    BigInteger shared(ECPrivateKeyParameters priv, ECPublicKeyParameters pub) {
        ECDHBasicAgreement ecdh = new ECDHBasicAgreement(); // pqshift:expect java.crypto.ecdh
        ecdh.init(priv);
        return ecdh.calculateAgreement(pub);
    }

    BigInteger[] sign(byte[] hash, ECPrivateKeyParameters priv) {
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest())); // pqshift:expect java.crypto.ecdsa-signature
        signer.init(true, priv);
        return signer.generateSignature(hash);
    }
}
