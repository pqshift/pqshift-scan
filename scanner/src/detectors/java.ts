import { initParsers } from "../engine/parsers.ts";
import { FindingSink } from "../engine/rule.ts";
import type { Detector, EcosystemReader } from "../types.ts";
import { detectSource } from "./java/ast.ts";
import { detectJvmConfig, detectProperties, detectSpringYaml } from "./java/config.ts";
import { detectRuntime, readJavaEcosystem, RUNTIME_FILES } from "./java/ecosystem.ts";
import { JAVA_RULES } from "./java/rules.ts";

/**
 * Java/Kotlin detector.
 *  - .java / .kt / .kts: tree-sitter AST (JSSE named groups, protocols, cipher suites, JCA Cipher /
 *    KeyAgreement / Signature / KEM, Bouncy Castle lightweight API, Netty, OkHttp, Apache HttpClient,
 *    jjwt / Nimbus / auth0 java-jwt / Spring JOSE).
 *  - *.properties, jvm.config, Spring application*.yml / bootstrap*.yml: line-oriented.
 *    YAML is scoped to Spring's own file names so CI workflows / docker-compose files are never read.
 *  - pom.xml, build.gradle(.kts), .java-version, .sdkmanrc, .tool-versions, system.properties:
 *    java.runtime.no-hybrid-pq when the pinned JDK predates hybrid PQ TLS.
 */
const SPRING_YAML = /(^|\/)(application|bootstrap)([-.][\w.-]+)?\.ya?ml$/;
const SPRING_PROPS = /(^|\/)(application|bootstrap)([-.][\w.-]+)?\.properties$/;

export const javaDetector: Detector = {
  id: "java",
  language: "java",
  include: [
    "**/*.{java,kt,kts}",
    "**/*.properties",
    "**/application*.{yml,yaml}", "**/bootstrap*.{yml,yaml}",
    "**/jvm.config",
    "**/pom.xml", "**/build.gradle", "**/.java-version", "**/.sdkmanrc", "**/.tool-versions",
  ],
  rules: JAVA_RULES,
  async init() {
    await initParsers(["java", "kotlin"]);
  },
  detect(file, ctx) {
    const sink = new FindingSink(JAVA_RULES, "java", file, ctx);
    const p = file.path;
    if (RUNTIME_FILES.test(p)) detectRuntime(p, file.content, sink);
    if (p.endsWith(".java")) detectSource("java", file.content, sink);
    else if (/\.kts?$/.test(p)) detectSource("kotlin", file.content, sink);
    else if (p.endsWith(".properties")) detectProperties(file.content, sink, SPRING_PROPS.test(p));
    else if (SPRING_YAML.test(p)) detectSpringYaml(file.content, sink);
    else if (/(^|\/)jvm\.config$/.test(p)) detectJvmConfig(file.content, sink);
    return sink.findings;
  },
};

export const javaEcosystem: EcosystemReader = {
  language: "java",
  include: [
    "**/pom.xml", "**/build.gradle", "**/build.gradle.kts", "**/gradle/libs.versions.toml",
    "**/.java-version", "**/.sdkmanrc", "**/.tool-versions", "**/system.properties",
  ],
  read(file) {
    return readJavaEcosystem(file.path, file.content);
  },
};
