// @ts-nocheck -- scanner fixture, not compiled
/**
 * Migration notes:
 *  - we used to call crypto.publicEncrypt() and crypto.createECDH('prime256v1') here
 *  - TLS used ecdhCurve: 'P-256' and maxVersion: 'TLSv1.2'
 *  - jwt.sign(payload, key, { algorithm: 'RS256' })
 */
export const MIGRATION_DOC = "Replaced crypto.publicEncrypt with ML-KEM; ecdhCurve: 'P-256' removed.";
