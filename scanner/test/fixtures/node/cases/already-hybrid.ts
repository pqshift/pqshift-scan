// @ts-nocheck -- scanner fixture, not compiled
import tls from "node:tls";
import { readFileSync } from "node:fs";

// Hybrid PQ first, classical fallbacks kept for older clients.
export const server = tls.createServer({
  key: readFileSync("key.pem"),
  cert: readFileSync("cert.pem"),
  ecdhCurve: "X25519MLKEM768:X25519:P-256",
});
