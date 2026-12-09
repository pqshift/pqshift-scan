package com.acme.mobile.net

import okhttp3.CipherSuite
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion

object HttpClients {
    private val legacySpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_2) // pqshift:expect java.tls.protocols-tls12-only
        .cipherSuites( // pqshift:expect java.tls.ciphers-no-tls13
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        )
        .build()

    private val modernSpec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
        .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
        .build()

    val legacy: OkHttpClient = OkHttpClient.Builder().connectionSpecs(listOf(legacySpec)).build()
    val modern: OkHttpClient = OkHttpClient.Builder().connectionSpecs(listOf(modernSpec)).build()
}
