// @ts-nocheck -- scanner fixture, not compiled
import https from "node:https";
import { readFileSync } from "node:fs";
import type { ServerOptions } from "node:https";
import { app } from "./app";

const options: ServerOptions = {
  key: readFileSync(process.env.TLS_KEY_PATH ?? "/etc/ssl/private/api.key"),
  cert: readFileSync(process.env.TLS_CERT_PATH ?? "/etc/ssl/certs/api.crt"),
  honorCipherOrder: true,
  // pqshift:expect-next node.tls.ecdh-curve
  ecdhCurve: "X25519:prime256v1:secp384r1",
};

https.createServer(options, app).listen(443);
