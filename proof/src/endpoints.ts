import tls from "node:tls";
import { DEFAULT_PQ_ENDPOINTS } from "../../core/src/index.ts";

/**
 * Public endpoints known to negotiate X25519MLKEM768, tried in order after the spec's own endpoint.
 * The live endpoint check passes when any of them negotiates the hybrid group, so one provider
 * having a bad day does not turn every proof red.
 */
export const PQ_ENDPOINT_FALLBACKS = [
  ...DEFAULT_PQ_ENDPOINTS,
  "www.cloudflare.com:443",
  "www.google.com:443",
] as const;

/** Spec value that skips the live endpoint check (the local observer still proves the client). */
export const LOCAL_ONLY_ENDPOINT = "local";

/** The ordered, de-duplicated list the probe tries: the repo's override (spec endpoint) first. */
export function endpointList(primary: string | undefined, extra: readonly string[] = PQ_ENDPOINT_FALLBACKS): string[] {
  if (primary === LOCAL_ONLY_ENDPOINT) return [];
  return [...new Set([primary, ...extra].filter((e): e is string => !!e && e !== LOCAL_ONLY_ENDPOINT))];
}

export interface EndpointHealth {
  endpoint: string;
  ok: boolean;
  ms: number;
  error?: string;
}

/**
 * Health check: a TLS 1.3 handshake offering only X25519MLKEM768. Success means the endpoint
 * negotiated the hybrid group (there is nothing else it could pick). Needs Node built with
 * OpenSSL >= 3.5. A scheduler can run this and pass healthy endpoints first.
 */
export function checkPqEndpoint(endpoint: string, opts: { timeoutMs?: number; rejectUnauthorized?: boolean } = {}): Promise<EndpointHealth> {
  const i = endpoint.lastIndexOf(":");
  const host = endpoint.slice(0, i);
  const port = Number(endpoint.slice(i + 1));
  const started = Date.now();
  return new Promise((resolve) => {
    const done = (ok: boolean, error?: string) => {
      sock.destroy();
      resolve({ endpoint, ok, ms: Date.now() - started, ...(error ? { error } : {}) });
    };
    const sock = tls.connect(
      { host, port, servername: host, ecdhCurve: "X25519MLKEM768", minVersion: "TLSv1.3", rejectUnauthorized: opts.rejectUnauthorized ?? true },
      () => done(true),
    );
    sock.setTimeout(opts.timeoutMs ?? 5000, () => done(false, "timeout"));
    sock.on("error", (e) => done(false, e.message));
  });
}

/** Check all endpoints in parallel; healthy ones first, original order kept within each group. */
export async function rankEndpoints(endpoints: readonly string[], opts?: { timeoutMs?: number }): Promise<EndpointHealth[]> {
  const results = await Promise.all(endpoints.map((e) => checkPqEndpoint(e, opts)));
  return [...results.filter((r) => r.ok), ...results.filter((r) => !r.ok)];
}
