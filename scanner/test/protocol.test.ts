import { describe, expect, it } from "vitest";
import type { Finding } from "../../core/src/index.ts";
import { markProtocolImplementations } from "../src/engine/protocol.ts";

const f = (path: string, line: number, primitive: Finding["primitive"] = "ecdh"): Finding => ({
  id: `f${line}`, ruleId: `x.${primitive}`, language: "go", primitive, usage: "key-exchange", severity: "high", fixability: "ai",
  location: { path, startLine: line, endLine: line }, snippet: "", message: "m.", metadata: {},
});
const mark = (path: string, content: string, line = 1, primitive?: Finding["primitive"]) => markProtocolImplementations([f(path, line, primitive)], path, content)[0]!;

describe("markProtocolImplementations", () => {
  it("makes SSH kex, PKCS#7, JCE and per-algorithm crypto files manual", () => {
    for (const p of ["paramiko/kex_curve25519.py", "lib/protocol/kex.js", "helper/pkcs7/decrypt.go", "src/main/java/com/jcraft/jsch/jce/DH.java", "lib/auth/recordingencryption/age.go"]) {
      expect(mark(p, "x").fixability, p).toBe("manual");
    }
    expect(mark("asyncssh/crypto/ec.py", "class _ECDH:\n    pass\n").fixability).toBe("manual");
  });

  it("keeps an app's own crypto helpers and common app folders on the AI path", () => {
    for (const p of ["internal/crypto/rsa.go", "src/utils/crypto/rsa.ts", "internal/protocol/handshake.go", "src/cms/tokens.ts", "src/jwk/keys.ts"]) {
      expect(mark(p, "func wrap() {\n\trsa.EncryptOAEP()\n}\n", 2).fixability, p).toBe("ai");
    }
  });

  it("matches camel-case key types, reversed equals and one-line arms, not DHCP", () => {
    expect(mark("a.go", "func f() {\n\tswitch t {\n\tcase KeyTypeRSA2048:\n\t\tx := rsa.EncryptOAEP()\n", 4).fixability).toBe("manual");
    expect(mark("A.java", "class A {\n  byte[] f() {\n    if (\"RSA\".equals(alg)) {\n      return c.doFinal(x);\n", 4).fixability).toBe("manual");
    expect(mark("a.ts", "export function f(alg) {\n  switch (alg) {\n    case 'RSA-OAEP': return crypto.publicEncrypt(k, d);\n", 3).fixability).toBe("manual");
    expect(mark("a.go", "func f() {\n\tswitch p {\n\tcase \"DHCP\":\n\t\tk, _ := ecdh.X25519().GenerateKey(r)\n", 4).fixability).toBe("ai");
  });

  it("ignores finished switches, guards and other functions", () => {
    const finished = "func f() {\n\tswitch alg {\n\tcase \"RSA\":\n\t\treturn errUnsupported\n\t}\n\tk, _ := ecdh.X25519().GenerateKey(r)\n";
    expect(mark("a.go", finished, 6).fixability).toBe("ai");
    const other = "export async function pick(alg) {\n  switch (alg) {\n    case 'rsa':\n      return 1;\n  }\n}\n\nexport async function wrap() {\n  return crypto.publicEncrypt(k, d);\n}\n";
    expect(mark("a.ts", other, 9).fixability).toBe("ai");
  });

  it("makes a branch of a user-chosen key type manual", () => {
    const src = "func (p *Policy) Decrypt() {\n\tswitch p.Type {\n\tcase KeyType_RSA2048, KeyType_RSA4096:\n\t\tswitch padding {\n\t\tcase PaddingScheme_PKCS1v15:\n\t\t\tplain, err = rsa.DecryptPKCS1v15(r, k, c)\n\t\tcase PaddingScheme_OAEP:\n\t\t\tplain, err = rsa.DecryptOAEP(h, r, k, c, nil)\n";
    const out = mark("sdk/keysutil/policy.go", src, 8, "rsa");
    expect(out.fixability).toBe("manual");
    expect(out.metadata.protocolImplementation).toBe("user-selected");
  });

  it("keeps an app's own hybrid-able key exchange as a code fix", () => {
    const src = "func handshake() {\n\tdhKey, err := ecdh.P256().GenerateKey(rand.Reader)\n";
    expect(mark("lib/resumption/client.go", src, 2).fixability).toBe("ai");
  });

  it("treats a multi-line crypto.Decrypter signature as the standard interface", () => {
    const src = "func (d dec) Decrypt(\n\trand io.Reader,\n\tct []byte,\n\topts crypto.DecrypterOpts,\n) ([]byte, error) {\n\treturn rsa.DecryptOAEP(h, rand, d.k, ct, nil)\n}\n";
    expect(mark("keystore/software.go", src, 6, "rsa").fixability).toBe("manual");
  });

  it("never touches TLS config findings", () => {
    expect(mark("lib/protocol/tls.go", "x", 1, "tls-config").fixability).toBe("ai");
  });
});
