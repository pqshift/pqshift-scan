// @ts-nocheck -- scanner fixture, not compiled
import { sign, verify } from "jsonwebtoken";
import { getSigningKey } from "./kms.mjs";

export async function serviceToken(aud: string) {
  const key = await getSigningKey();
  return sign({ aud }, key, { // pqshift:expect node.jwt.classical-signature
    algorithm: "ES384",
    expiresIn: 300,
  });
}

export function check(token: string, pub: string) {
  return verify(token, pub, { algorithms: ["ES384"] });
}
