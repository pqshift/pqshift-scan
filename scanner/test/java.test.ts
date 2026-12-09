import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scanRepo } from "../src/index.ts";
import { javaDetector, javaEcosystem } from "../src/detectors/java.ts";
import { bcSupportsHybridPq, jdkSupportsHybridPq, parseJavaVersion } from "../src/detectors/java/ecosystem.ts";

const root = fileURLToPath(new URL("./fixtures/java/ecosystem", import.meta.url));

describe("java ecosystem facts", async () => {
  const scan = await scanRepo({ root, repo: "t/java", commitSha: "x", detectors: [javaDetector], ecosystemReaders: [javaEcosystem] });
  const fact = (path: string, name = "java") => scan.ecosystem.find((f) => f.path === path && f.name === name);

  it("reads .java-version", () => {
    expect(fact("jenv/.java-version")).toMatchObject({ kind: "runtime-version", version: "17.0", supportsHybridPq: false });
    expect(fact("jenv-25/.java-version")).toMatchObject({ version: "temurin64-25.0.5", supportsHybridPq: true });
  });

  it("reads .sdkmanrc, Kotlin jvmTarget and Maven 1.8 targets", () => {
    expect(fact("sdk27/.sdkmanrc")).toMatchObject({ version: "27.0.1-tem", supportsHybridPq: true });
    expect(fact("kts-jvmtarget/build.gradle.kts")).toMatchObject({ version: "17", supportsHybridPq: false });
    expect(fact("maven-bc15/pom.xml")).toMatchObject({ version: "1.8", supportsHybridPq: false });
  });

  it("reads Bouncy Castle versions from poms and version catalogs", () => {
    expect(fact("maven-bc15/pom.xml", "org.bouncycastle:bcprov-jdk15on")).toMatchObject({ kind: "dependency-version", version: "1.70", supportsHybridPq: false });
    expect(fact("catalog/gradle/libs.versions.toml", "org.bouncycastle:bcprov-jdk18on")).toMatchObject({ version: "1.81", supportsHybridPq: true });
    expect(fact("catalog/gradle/libs.versions.toml", "org.bouncycastle:bctls-jdk18on")).toMatchObject({ version: "1.80", supportsHybridPq: false });
  });

  it("emits java.runtime.no-hybrid-pq only for too-old runtime pins (bytecode targets stay facts)", () => {
    const runtime = scan.findings.filter((f) => f.ruleId === "java.runtime.no-hybrid-pq").map((f) => `${f.location.path}:${f.location.startLine}`).sort();
    expect(runtime).toEqual(["jenv/.java-version:1"]);
    for (const f of scan.findings) expect(f).toMatchObject({ fixability: "recipe", recipeHint: "java.runtime.bump", primitive: "runtime", usage: "dependency" });
  });
});

describe("java version thresholds", () => {
  const ok = (v: string) => jdkSupportsHybridPq(parseJavaVersion(v)!);
  it("JDK: 27+, 25.0.5+, bare 25", () => {
    expect(ok("27")).toBe(true);
    expect(ok("25")).toBe(true);
    expect(ok("25.0.5")).toBe(true);
    expect(ok("25.0.4")).toBe(false);
    expect(ok("26.0.2")).toBe(false);
    expect(ok("21.0.9")).toBe(false);
    expect(ok("1.8")).toBe(false);
    expect(parseJavaVersion("corretto-17.0.9.8.1")).toMatchObject({ major: 17, update: 9 });
  });
  it("Bouncy Castle: 1.81+ (jdk18on)", () => {
    expect(bcSupportsHybridPq("bctls-jdk18on", "1.81")).toBe(true);
    expect(bcSupportsHybridPq("bctls-jdk18on", "1.78.1")).toBe(false);
    expect(bcSupportsHybridPq("bcprov-jdk15on", "1.70")).toBe(false);
  });
});
