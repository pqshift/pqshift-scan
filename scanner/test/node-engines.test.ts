import { describe, expect, it } from "vitest";
import { rangeAllowsHybrid } from "../src/detectors/node/runtime.ts";

describe("engines.node ranges: bump only when capped below every hybrid release", () => {
  it.each([
    [">=12", true], [">=18.17.0", true], ["*", true], ["^22", true], ["22.x", true], ["^24.1.0", true], ["20 || 22", true],
    [">=16 <23", true], ["^18.17.0", false], ["18.x", false], ["20", false], [">=16 <21", false], ["~22.19.0", false], ["^20 || ^23", false],
  ])("%s -> %s", (range, ok) => expect(rangeAllowsHybrid(range)).toBe(ok));
});
