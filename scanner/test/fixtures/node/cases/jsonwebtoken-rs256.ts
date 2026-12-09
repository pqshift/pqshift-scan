// @ts-nocheck -- scanner fixture, not compiled
import jwt from "jsonwebtoken";
import { readFileSync } from "node:fs";

const privateKey = readFileSync("keys/jwt.key");
const SIGN_OPTS: jwt.SignOptions = { algorithm: "RS256", expiresIn: "15m", issuer: "auth.example.com" };

export function issueAccessToken(sub: string): string {
  return jwt.sign({ sub }, privateKey, SIGN_OPTS); // pqshift:expect node.jwt.classical-signature
}
