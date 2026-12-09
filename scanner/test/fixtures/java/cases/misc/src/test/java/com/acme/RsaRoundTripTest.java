package com.acme;

import javax.crypto.Cipher;
import org.junit.jupiter.api.Test;

class RsaRoundTripTest {
    @Test
    void roundTrip() throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding"); // pqshift:expect java.crypto.rsa-encrypt
        c.init(Cipher.ENCRYPT_MODE, TestKeys.rsa().getPublic());
    }
}
