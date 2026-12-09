package com.acme.gateway

fun main(args: Array<String>) {
    System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1,ffdhe2048") // pqshift:expect java.jsse.named-groups
    val tag = "build-${args.size}"
    System.setProperty("app.tag", tag)
    runApplication(args)
}
