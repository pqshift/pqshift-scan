package com.acme.session;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

import javax.crypto.Mac;
import javax.crypto.SecretKey;

class HmacOnly {
    String token(SecretKey key) {
        return Jwts.builder().setSubject("svc").signWith(key, SignatureAlgorithm.HS256).compact();
    }

    Mac mac() throws Exception {
        return Mac.getInstance("HmacSHA256");
    }
}
