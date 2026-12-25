/**
 * Unit tests for src/fingerprints/database.ts
 * Profile names resolve in every documented spelling.
 */
import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { getProfile, listProfiles } from "../../src/fingerprints/database.js";

describe("getProfile", () => {
  for (const family of ["chrome", "firefox", "safari", "edge", "tor"]) {
    it(`resolves every spelling of the latest ${family} profile`, () => {
      const latest = getProfile(family);
      assert.ok(latest);
      for (const name of [`${family}Latest`, `${family}-latest`, `${family}_latest`, `${family} latest`]) {
        assert.equal(getProfile(name), latest, name);
      }
    });
  }

  it("resolves every listed name", () => {
    for (const name of listProfiles()) assert.ok(getProfile(name), name);
  });
});
