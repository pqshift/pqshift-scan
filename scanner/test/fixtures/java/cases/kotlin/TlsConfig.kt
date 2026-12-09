package com.acme.gateway.tls

import javax.crypto.Cipher as JCipher
import javax.crypto.KeyAgreement
import javax.net.ssl.SSLEngine

private const val CLASSICAL = "secp256r1"
private val GROUPS = arrayOf("x25519", CLASSICAL)

class TlsConfig {
    fun tune(engine: SSLEngine) {
        engine.sslParameters = engine.sslParameters.apply {
            namedGroups = GROUPS // pqshift:expect java.jsse.named-groups
            protocols = arrayOf("TLSv1.3", "TLSv1.2")
        }
    }

    fun legacy(engine: SSLEngine) {
        engine.enabledProtocols = arrayOf("TLSv1.2") // pqshift:expect java.tls.protocols-tls12-only
    }

    fun wrap(): JCipher = JCipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding") // pqshift:expect java.crypto.rsa-encrypt

    fun agree(): KeyAgreement = KeyAgreement.getInstance("XDH") // pqshift:expect java.crypto.ecdh
}
