// @ts-nocheck -- scanner fixture, not compiled
import https from "https";

// Legacy payment gateway chokes on TLS 1.3 handshakes.
export const gatewayAgent = new https.Agent({
  keepAlive: true,
  minVersion: "TLSv1.2",
  maxVersion: "TLSv1.2", // pqshift:expect node.tls.max-version-blocks-hybrid
});
