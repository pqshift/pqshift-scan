package com.acme.sso.legacy;

import java.security.Key;

class LegacyPkcs1 {
    byte[] decrypt(byte[] blob, Key privateKey) throws Exception {
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(
            "RSA/ECB/PKCS1Padding"); // pqshift:expect java.crypto.rsa-encrypt
        c.init(javax.crypto.Cipher.DECRYPT_MODE, privateKey);
        return c.doFinal(blob);
    }
}
