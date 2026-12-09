package com.acme.gateway.pq

import javax.net.ssl.SSLParameters

/** Already hybrid; interpolated strings and dynamic values are not resolved. */
class HybridKotlin(private val extra: String) {
    fun params(): SSLParameters = SSLParameters().apply {
        namedGroups = arrayOf("X25519MLKEM768", "x25519", "secp256r1")
        protocols = arrayOf("TLSv1.3")
    }

    fun dynamic() {
        System.setProperty("jdk.tls.namedGroups", "x25519,$extra")
    }
}
