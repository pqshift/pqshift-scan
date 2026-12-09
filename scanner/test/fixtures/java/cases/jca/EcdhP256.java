package com.acme.iot.pairing;

import javax.crypto.KeyAgreement;

public class EcdhP256 {
    private static final String ALG = "ECDH";

    KeyAgreement agreement() throws Exception {
        return KeyAgreement.getInstance(ALG, "SunEC"); // pqshift:expect java.crypto.ecdh
    }
}
