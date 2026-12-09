package com.acme.vault.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.PublicKey;

public class KeyWrapService {
    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    public byte[] wrap(SecretKey dek, PublicKey kek) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION); // pqshift:expect java.crypto.rsa-encrypt
        cipher.init(Cipher.WRAP_MODE, kek);
        return cipher.wrap(dek);
    }

    public byte[] seal(byte[] data, SecretKey key) throws GeneralSecurityException {
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, key);
        return aes.doFinal(data);
    }
}
