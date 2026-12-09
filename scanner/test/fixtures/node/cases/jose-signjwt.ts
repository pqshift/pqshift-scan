// @ts-nocheck -- scanner fixture, not compiled
import { SignJWT, importPKCS8 } from "jose";

const alg = "ES256";

export async function mintIdToken(sub: string, pkcs8: string): Promise<string> {
  const key = await importPKCS8(pkcs8, alg);
  return new SignJWT({ sub })
    .setProtectedHeader({ alg, kid: "2026-01" }) // pqshift:expect node.jwt.classical-signature
    .setIssuedAt()
    .setExpirationTime("10m")
    .sign(key);
}
