import { describe, expect, it } from "vitest";
import { rustDetector, rustEcosystem, cargoDeps } from "../src/detectors/rust.ts";

const scan = (path: string, content: string) => rustDetector.detect({ path, content, language: "rust" }, { isNonProduction: false });

describe("rust detector", () => {
  it("downgrades ring providers inside #[cfg(test)] modules and tests.rs to low", () => {
    const src = "fn a() {}\n#[cfg(all(test, feature = \"x\"))]\nmod tests {\n  fn t() { rustls::crypto::ring::default_provider(); }\n}\n";
    expect(scan("src/lib.rs", src).map((f) => f.severity)).toEqual(["low"]);
    expect(scan("src/tests.rs", "fn t() { rustls::crypto::ring::default_provider(); }\n").map((f) => f.severity)).toEqual(["low"]);
  });

  it("marks a ring provider next to ServerConfig as tls-server", () => {
    const [f] = scan("src/main.rs", "let c = rustls::ServerConfig::builder_with_provider(Arc::new(\n  rustls::crypto::ring::default_provider(),\n));\n");
    expect(f!.usage).toBe("tls-server");
  });

  it("ignores use statements and dev-dependencies", () => {
    expect(scan("src/lib.rs", "use rustls::crypto::ring::default_provider;\n")).toEqual([]);
    expect(cargoDeps('[dev-dependencies]\nrustls = { version = "0.23", features = ["ring"] }\n')).toEqual([]);
  });

  it("follows `use ...::ring::default_provider` to bare calls", () => {
    const src = "use rustls::crypto::ring::default_provider;\nfn main() {\n    let p = default_provider();\n}\n";
    expect(scan("src/main.rs", src).map((f) => f.location.startLine)).toEqual([3]);
  });

  it("reads rustls versions from Cargo.lock as ecosystem facts", () => {
    const facts = rustEcosystem.read({ path: "Cargo.lock", content: '[[package]]\nname = "rustls"\nversion = "0.23.21"\n\n[[package]]\nname = "rustls"\nversion = "0.23.27"\n', language: "rust" });
    expect(facts.map((f) => [f.version, f.supportsHybridPq])).toEqual([["0.23.21", false], ["0.23.27", true]]);
  });

  const toml = (c: string) => scan("Cargo.toml", c).map((f) => f.ruleId);

  it("knows which crates default to which provider", () => {
    expect(toml('[dependencies]\nrustls = { version = "0.23", features = ["ring"] }\n')).toEqual([]);
    expect(toml('[dependencies]\nquinn = "0.11"\n')).toEqual(["rust.cargo.rustls-ring-only"]);
    expect(toml('[dependencies]\nquinn = { version = "0.11", features = ["rustls-aws-lc-rs"] }\n')).toEqual(["rust.cargo.rustls-ring-only"]);
    expect(toml('[dependencies]\nquinn = { version = "0.11", default-features = false, features = ["rustls-aws-lc-rs", "runtime-tokio"] }\n')).toEqual([]);
    expect(toml('[dependencies]\nrustls = { workspace = true, features = ["ring"] }\n')).toEqual([]);
  });

  it("reads dotted keys, default_features and skips [[bin]] tables", () => {
    expect(toml('[dependencies]\nrustls.version = "0.23"\nrustls.default_features = false\nrustls.features = ["ring"]\n')).toEqual(["rust.cargo.rustls-ring-only"]);
    expect(cargoDeps('[dependencies]\nserde = "1"\n[[bin]]\nname = { x = 1 }\n').map((d) => d.name)).toEqual(["serde"]);
  });

  it("tells old rustls requirements to raise the version along with prefer-post-quantum", () => {
    const [f] = scan("Cargo.toml", '[dependencies]\nrustls = { version = "0.23.12", default-features = false, features = ["aws_lc_rs"] }\n');
    expect(f!.message).toContain("0.23.27");
    expect(scan("Cargo.toml", '[dependencies]\nrustls = { version = "0.23.30", default-features = false, features = ["aws_lc_rs"] }\n')[0]!.message).not.toContain("Raise");
  });

  it("only treats the inside of a test module as test code", () => {
    const src = "#[cfg(test)]\nmod tests {\n  fn t() {}\n}\n\npub fn client() {\n    rustls::crypto::ring::default_provider();\n}\n";
    expect(scan("src/lib.rs", src).map((f) => f.severity)).toEqual(["high"]);
    const ext = "#[cfg(test)]\nmod tests;\n\nmod tls {\n    fn p() { rustls::crypto::ring::default_provider(); }\n}\n";
    expect(scan("src/lib.rs", ext).map((f) => f.severity)).toEqual(["high"]);
    const any = "#[cfg(any(test, feature = \"x\"))]\nmod m {\n    fn p() { rustls::crypto::ring::default_provider(); }\n}\n";
    expect(scan("src/lib.rs", any).map((f) => f.severity)).toEqual(["high"]);
  });

  it("skips only positive ring feature gates on the item itself", () => {
    expect(scan("src/a.rs", '#[cfg(not(feature = "ring"))]\nfn p() -> P {\n    rustls::crypto::ring::default_provider()\n}\n')).toHaveLength(1);
    expect(scan("src/a.rs", '#[cfg(feature = "string-keys")]\nfn p() -> P {\n    rustls::crypto::ring::default_provider()\n}\n')).toHaveLength(1);
    expect(scan("src/a.rs", '#[cfg(all(feature = "crypto-ring", not(feature = "fips")))]\npub fn p() -> P {\n    rustls::crypto::ring::default_provider()\n}\n')).toEqual([]);
    const after = '#[cfg(feature = "tls-ring")]\nfn a() -> P { x() }\n\nfn b() -> P {\n    rustls::crypto::ring::default_provider()\n}\n';
    expect(scan("src/a.rs", after)).toHaveLength(1);
  });

  it("follows `use rustls::crypto::ring;` and nested imports, ignores re-exports and block comments", () => {
    expect(scan("src/a.rs", "use rustls::crypto::ring;\nfn m() {\n    ring::default_provider().install_default();\n}\n")).toHaveLength(1);
    expect(scan("src/a.rs", "use rustls::crypto::{ring::default_provider, CryptoProvider};\nfn m() {\n    default_provider();\n}\n")).toHaveLength(1);
    expect(scan("src/a.rs", "pub(crate) use rustls::crypto::ring::default_provider;\n")).toEqual([]);
    expect(scan("src/a.rs", "/*\n rustls::crypto::ring::default_provider()\n*/\nfn m() {}\n")).toEqual([]);
  });
});
