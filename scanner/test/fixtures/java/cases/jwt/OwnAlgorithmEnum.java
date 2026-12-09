package com.acme.media;

/** A local enum called SignatureAlgorithm in a file with no JWT library import. */
public class OwnAlgorithmEnum {
    enum SignatureAlgorithm { RS256, ES256 }
    enum Algorithm { RSA256 }

    SignatureAlgorithm pick() {
        return SignatureAlgorithm.RS256;
    }

    static class Algorithms {
        static Object RSA256(Object a, Object b) { return a; }
    }
}
