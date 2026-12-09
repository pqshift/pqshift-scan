import type { Language, VerificationSpec, VerificationTarget } from "../../core/src/index.ts";
import { endpointList } from "./endpoints.ts";
import { PROOF_DIR } from "./paths.ts";

/**
 * One proof step. The workflow and the sandbox run exactly these: `docker run <image> sh -c <command>`
 * with the repo at /work and the pqprobe binary on PATH. Every command prints PQSHIFT_RESULT lines.
 */
export interface ProofStep {
  name: string;
  target: VerificationTarget["kind"];
  image: string;
  command: string;
}

/**
 * Container images per language. Each ships OpenSSL >= 3.5 (or its own TLS stack) on Debian
 * trixie / Ubuntu 26.04. Keys are strings so new core languages (e.g. "config") fall back cleanly.
 */
export const DEFAULT_IMAGES: Record<string, string> = {
  go: "golang:1.25",
  python: "python:3.13",
  node: "node:24",
  java: "eclipse-temurin:25-jdk",
  // Infra config (nginx, sshd, Dockerfiles, CI images): a plain trixie base, or a server image below.
  config: "debian:trixie-slim",
  // OpenSSH >= 9.9 for mlkem768x25519-sha256; the command installs it if the image lacks it.
  ssh: "debian:trixie-slim",
  nginx: "nginx:1.29",
  caddy: "caddy:2",
  haproxy: "haproxy:3.2",
};

export type ImageMap = Partial<Record<string, string>>;

/** For config repos, pick a server image from the start command (nginx, caddy, haproxy). */
function serverImage(language: string, startCommand: string, img: Record<string, string | undefined>): string {
  if (language === "config") {
    const bin = startCommand.trim().split(/\s+/)[0]?.split("/").pop() ?? "";
    if (bin && img[bin]) return img[bin]!;
  }
  return img[language] ?? img.config!;
}

const HARNESS = `${PROOF_DIR}/probe/harness`;

/** Shell-quote one argument. */
export function shq(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function harnessCommand(language: Language | string, entry: string | undefined): string | null {
  const e = shq(entry ?? "");
  switch (language) {
    case "go":
      return `pqprobe go-harness --entry ${e}`;
    case "python":
      return `python3 ${HARNESS}/python_harness.py ${e}`;
    case "node":
      return `node ${HARNESS}/node_harness.mjs ${e}`;
    case "java":
      // Repo classes come from PQSHIFT_JAVA_CLASSPATH, else the usual Maven / Gradle output dirs (built by an earlier step).
      return `java -cp "\${PQSHIFT_JAVA_CLASSPATH:-target/classes:build/classes/java/main}" ${HARNESS}/PqshiftHarness.java ${e}`;
    default:
      return null; // e.g. "config": no code to act as a client
  }
}

export function proofSteps(spec: VerificationSpec, images: ImageMap = {}): ProofStep[] {
  const img: Record<string, string | undefined> = { ...DEFAULT_IMAGES, ...images };
  const langImage = img[spec.language] ?? img.config!;
  const steps: ProofStep[] = [];

  for (const t of spec.targets) {
    switch (t.kind) {
      case "tls-client": {
        const harness = harnessCommand(spec.language, t.entry);
        if (!harness) {
          // Fail closed and say why, rather than "proving" something unrelated.
          steps.push({
            name: `Repo TLS client negotiates ${spec.requiredGroup}`,
            target: t.kind,
            image: langImage,
            command: `pqprobe run --name ${shq(`repo-client:${spec.language}`)} -- sh -c ${shq(`echo 'pqshift: no tls-client harness for language ${spec.language}; use a tls-server, ssh or build-and-test target' >&2; exit 1`)}`,
          });
        } else steps.push({
          name: `Repo TLS client negotiates ${spec.requiredGroup}${t.entry ? ` (${t.entry})` : " (runtime defaults)"}`,
          target: t.kind,
          image: langImage,
          command: `pqprobe observe --name ${shq(`repo-client:${t.entry ?? "defaults"}`)} -- ${harness}`,
        });
        const endpoints = endpointList(t.endpoint);
        if (endpoints.length) {
          steps.push({
            name: `Live hybrid PQ endpoint reachable (${endpoints[0]})`,
            target: t.kind,
            image: langImage,
            command: `pqprobe dial ${endpoints.map(shq).join(" ")}`,
          });
        }
        break;
      }
      case "tls-server":
        steps.push({
          name: `Repo TLS server on :${t.port} negotiates ${spec.requiredGroup}`,
          target: t.kind,
          image: serverImage(spec.language, t.startCommand, img),
          command: `pqprobe tls-server --port ${t.port} --start ${shq(t.startCommand)}`,
        });
        break;
      case "ssh":
        steps.push({
          name: `SSH config ${t.configPath} negotiates a post-quantum hybrid (${spec.requiredGroup})`,
          target: t.kind,
          image: img.ssh!,
          command:
            `pqprobe ssh-tools 2>/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server openssh-client >/dev/null; } ; ` +
            `pqprobe ssh --config ${shq(t.configPath)}`,
        });
        break;
      case "kem-roundtrip":
        steps.push({ name: "Hybrid KEM round-trip", target: t.kind, image: langImage, command: `pqprobe run --name kem-roundtrip -- sh -c ${shq(t.testCommand)}` });
        break;
      case "build-and-test":
        steps.push({ name: "Build and test", target: t.kind, image: langImage, command: `pqprobe run --name build-and-test -- sh -c ${shq(t.command)}` });
        break;
    }
  }
  return steps;
}

/** Env every step gets. */
export function stepEnv(spec: VerificationSpec): Record<string, string> {
  return {
    PQSHIFT_CHECK_FALLBACK: String(spec.checkClassicalFallback),
    PQSHIFT_REQUIRED_GROUP: spec.requiredGroup,
    // The repo is mounted into a root container but owned by the CI user, so git refuses it
    // ("dubious ownership") and `go build` fails while stamping VCS info. The proof never needs that stamp.
    ...(spec.language === "go" ? { GOFLAGS: "-buildvcs=false" } : {}),
  };
}
