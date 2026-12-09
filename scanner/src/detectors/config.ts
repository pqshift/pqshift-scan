import type { EcosystemFact } from "../../../core/src/index.ts";
import { FindingSink } from "../engine/rule.ts";
import type { DetectContext, Detector, EcosystemReader, SourceFile } from "../types.ts";
import { analyzeElb, isElbCandidatePath } from "./config/aws-elb.ts";
import { analyzeDockerfile, dockerFacts, isDockerfilePath } from "./config/dockerfile.ts";
import { AWS_ELB_RULES, CLOUD_LB_RULES, CONFIG_RULES as BASE_RULES } from "./config/rules.ts";
import { analyzeCloudLb } from "./config/cloud-lb.ts";
import { analyzeCaddy, analyzeHaproxy, analyzeNginxApache, isCaddyPath, isHaproxyPath } from "./config/servers.ts";
import { analyzeSsh, isSshPath } from "./config/ssh.ts";
import { analyzeWorkflow, isWorkflowPath } from "./config/workflows.ts";

export { THRESHOLDS } from "./config/thresholds.ts";

/**
 * Cross-language config detector: Dockerfiles / Containerfiles, GitHub Actions workflows, sshd/ssh config KEX,
 * nginx / Caddy / HAProxy / Apache TLS group settings, and AWS load balancer TLS policies in IaC. No tree-sitter grammar: small line/structure parsers
 * under ./config/. Version thresholds live in ./config/thresholds.ts (THRESHOLDS, with sources).
 */
const DOCKER_GLOBS = ["**/Dockerfile", "**/Dockerfile.*", "**/Dockerfile-*", "**/*.dockerfile", "**/*.Dockerfile", "**/Containerfile", "**/Containerfile.*"];
const WORKFLOW_GLOBS = ["**/.github/workflows/*.yml", "**/.github/workflows/*.yaml"];
const SSH_GLOBS = ["**/sshd_config", "**/ssh_config", "**/sshd_config.*", "**/ssh_config.*", "**/sshd_config.d/*", "**/ssh_config.d/*", "**/.ssh/config", "**/ssh/*"];
// Infrastructure-as-code that sets AWS load balancer TLS policies (Terraform, CloudFormation, Kubernetes annotations).
const IAC_GLOBS = ["**/*.tf", "**/*.bicep", "**/azuredeploy*.json", "**/main.json", "**/*.yaml", "**/*.yml", "**/*.template", "**/*.template.json", "**/*.cfn.json"];
const CONFIG_RULES = [...BASE_RULES, ...AWS_ELB_RULES, ...CLOUD_LB_RULES];
const SERVER_GLOBS = ["**/*.conf", "**/*.conf.template", "**/sites-available/*", "**/sites-enabled/*", "**/Caddyfile", "**/Caddyfile.*", "**/*.caddyfile", "**/*.Caddyfile", "**/haproxy*.cfg", "**/haproxy/**/*.cfg"];

export const configDetector: Detector = {
  id: "config",
  language: "config",
  include: [...DOCKER_GLOBS, ...WORKFLOW_GLOBS, ...SSH_GLOBS, ...SERVER_GLOBS, ...IAC_GLOBS],
  rules: CONFIG_RULES,
  detect(file: SourceFile, ctx: DetectContext) {
    const sink = new FindingSink(CONFIG_RULES, "config", file, ctx);
    const path = file.path;
    const lines = file.content.split("\n");
    const snippet = (a: number, b: number) => lines.slice(a - 1, b).join("\n").trim();

    if (isDockerfilePath(path)) {
      if (!/^\s*FROM\s/im.test(file.content)) return [];
      for (const h of analyzeDockerfile(file.content).hits) {
        sink.add(h.ruleId, { startLine: h.startLine, endLine: h.endLine, snippet: h.snippet, message: h.message, metadata: h.metadata });
      }
    } else if (isWorkflowPath(path)) {
      if (!/setup-(go|node|java|python)|container\s*:/.test(file.content)) return [];
      for (const h of analyzeWorkflow(file.content).hits) {
        sink.add(h.ruleId, { startLine: h.startLine, endLine: h.endLine, snippet: snippet(h.startLine, h.endLine), message: h.message, metadata: h.metadata });
      }
    } else if (isSshPath(path)) {
      for (const h of analyzeSsh(path, file.content)) sink.add(h.ruleId, { startLine: h.line, snippet: h.snippet, message: h.message, metadata: h.metadata });
    } else if (isElbCandidatePath(path)) {
      for (const h of analyzeElb(path, file.content)) sink.add(h.ruleId, { startLine: h.line, endLine: h.endLine, snippet: h.snippet, metadata: h.metadata });
      for (const h of analyzeCloudLb(file.content)) sink.add(h.ruleId, { startLine: h.line, snippet: h.snippet, metadata: h.metadata });
    } else {
      const hits = isCaddyPath(path) ? analyzeCaddy(file.content)
        : isHaproxyPath(path) ? analyzeHaproxy(file.content)
        : analyzeNginxApache(file.content);
      for (const h of hits) sink.add(h.ruleId, { startLine: h.line, snippet: h.snippet, usage: h.usage, metadata: h.metadata });
    }
    return sink.findings;
  },
};

/** Facts for Docker base images (Dockerfile FROM lines and CI job containers): name "docker:<image>", version = tag. */
export const configEcosystem: EcosystemReader = {
  language: "config",
  include: [...DOCKER_GLOBS, ...WORKFLOW_GLOBS],
  read(file): EcosystemFact[] {
    if (isDockerfilePath(file.path)) return dockerFacts(file.path, file.content);
    if (isWorkflowPath(file.path)) return analyzeWorkflow(file.content).facts.map((f) => ({ ...f, path: file.path }));
    return [];
  },
};
