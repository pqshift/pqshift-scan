package com.acme.util;

import java.security.MessageDigest;
import java.util.Calendar;

/** Same-named methods on unrelated classes, and strings that merely mention crypto APIs. */
public class LookalikeGetInstance {
    private static final Logger LOG = Logger.getInstance("RSA");

    void run() throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        Calendar cal = Calendar.getInstance();
        Registry.getInstance("ECDH").register(this);
        LOG.info("Cipher.getInstance(\"RSA/ECB/PKCS1Padding\") is deprecated in this codebase");
        // KeyAgreement.getInstance("X25519") was removed in v3
        /* System.setProperty("jdk.tls.namedGroups", "x25519"); */
        String doc = "Use SSLParameters.setNamedGroups(new String[]{\"x25519\"}) carefully";
        LOG.info(doc + md.getAlgorithm() + cal.getTimeZone());
    }
}
