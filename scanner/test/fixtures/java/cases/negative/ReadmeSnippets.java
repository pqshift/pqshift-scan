package com.acme.docs;

/**
 * Example from our wiki:
 * <pre>
 *   SSLParameters p = socket.getSSLParameters();
 *   p.setNamedGroups(new String[]{"x25519"});
 *   Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
 * </pre>
 */
public class ReadmeSnippets {
    static final String HELP = "Set -Djdk.tls.namedGroups=x25519 to restrict groups";

    String help() { return HELP; }
}
