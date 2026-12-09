package com.acme.game.engine;

/** Own classes that happen to share Bouncy Castle names; no org.bouncycastle import. */
public class NotBouncyCastle {
    static class RSAEngine { void tick() {} }
    static class X25519Agreement { }

    void start() {
        RSAEngine engine = new RSAEngine(); // "Render Scene Assembly" engine
        engine.tick();
        Object marker = new X25519Agreement();
        System.out.println(marker);
    }
}
