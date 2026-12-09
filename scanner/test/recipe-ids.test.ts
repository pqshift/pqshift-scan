import { describe, expect, it } from "vitest";
import { DETECTORS, RECIPE_IDS } from "../src/index.ts";

describe("recipe ids", () => {
  it("every recipe rule has a recipeHint from RECIPE_IDS, and no other rule has one", () => {
    for (const d of DETECTORS) {
      for (const r of d.rules) {
        if (r.fixability === "recipe") expect(RECIPE_IDS as readonly string[], `${r.id} recipeHint`).toContain(r.recipeHint);
        else expect(r.recipeHint, `${r.id} is ${r.fixability} but has a recipeHint`).toBeUndefined();
      }
    }
  });

  it("rule ids are unique across detectors", () => {
    const ids = DETECTORS.flatMap((d) => d.rules.map((r) => r.id));
    expect(new Set(ids).size).toBe(ids.length);
  });
});
