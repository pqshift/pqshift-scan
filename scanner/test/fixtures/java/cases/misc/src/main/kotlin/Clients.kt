package com.acme.clients

import javax.crypto.Cipher
import javax.crypto.KEM
import javax.net.ssl.SSLSocket

class Clients {
    private val alpn = listOf("h2", "http/1.1")

    fun legacy(socket: SSLSocket) {
        socket.enabledProtocols = listOf("TLSv1.2", "TLSv1.1").toTypedArray() // pqshift:expect java.tls.protocols-tls12-only
        socket.sslParameters = socket.sslParameters.also { it.applicationProtocols = alpn.toTypedArray() }
    }

    fun hpke() = KEM.getInstance("DHKEM") // pqshift:expect java.crypto.ecdh

    fun ecies() = Cipher.getInstance("ECIES", "BC") // pqshift:expect java.crypto.ecies

    fun aes() = Cipher.getInstance("AES/GCM/NoPadding")
}
