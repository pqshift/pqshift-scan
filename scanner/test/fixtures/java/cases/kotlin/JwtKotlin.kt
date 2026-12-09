package com.acme.auth

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import java.security.Signature

class JwtKotlin {
    fun header(): JWSHeader = JWSHeader.Builder(JWSAlgorithm.ES256).build() // pqshift:expect java.jwt.ecdsa-signature

    fun sign(data: ByteArray, key: java.security.PrivateKey): ByteArray =
        Signature.getInstance("SHA384withRSA").run { // pqshift:expect java.crypto.rsa-signature
            initSign(key)
            update(data)
            sign()
        }
}
