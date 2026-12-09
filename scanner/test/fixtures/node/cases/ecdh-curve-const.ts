// @ts-nocheck -- scanner fixture, not compiled
import * as tls from "tls";

const CURVES = ["X25519", "P-256"].join(":");
const ECDH_CURVE = "P-256";

export function connectUpstream(host: string, port: number) {
  return tls.connect({
    host,
    port,
    servername: host,
    ecdhCurve: ECDH_CURVE, // pqshift:expect node.tls.ecdh-curve
  });
}
void CURVES;
