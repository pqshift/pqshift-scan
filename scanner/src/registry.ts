import type { Detector, EcosystemReader } from "./types.ts";
import { goDetector, goEcosystem } from "./detectors/go.ts";
import { pythonDetector, pythonEcosystem } from "./detectors/python.ts";
import { nodeDetector, nodeEcosystem } from "./detectors/node.ts";
import { javaDetector, javaEcosystem } from "./detectors/java.ts";
import { configDetector, configEcosystem } from "./detectors/config.ts";
import { rustDetector, rustEcosystem } from "./detectors/rust.ts";

/** Add a language by registering its detector + ecosystem reader here. */
export const DETECTORS: Detector[] = [goDetector, pythonDetector, nodeDetector, javaDetector, rustDetector, configDetector];
export const ECOSYSTEM_READERS: EcosystemReader[] = [goEcosystem, pythonEcosystem, nodeEcosystem, javaEcosystem, rustEcosystem, configEcosystem];
