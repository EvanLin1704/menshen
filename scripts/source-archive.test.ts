import { expect, test } from "bun:test";
import { checkRecipeVersion, manifestDecision, parseSha512sums } from "./source-archive";
import { renderOffer } from "./source-offer";
import type { SourceOffer } from "./source-offer";

test("reads inline and multiline APKBUILD SHA-512 lists", () => {
  const upstream = "1".repeat(128);
  const patch = "f".repeat(128);
  const recipe = `pkgver=8.0.8
pkgrel=0
sha512sums="
  ${upstream}  suricata-8.0.8.tar.gz
  ${patch}  fix.patch
  "
`;
  expect([...parseSha512sums(recipe)]).toEqual([
    ["suricata-8.0.8.tar.gz", upstream], ["fix.patch", patch],
  ]);
  expect([...parseSha512sums(`sha512sums="${upstream}  suricata-8.0.8.tar.gz"`)]).toEqual([
    ["suricata-8.0.8.tar.gz", upstream],
  ]);
  expect(() => parseSha512sums(recipe.replace("fix.patch", "suricata-8.0.8.tar.gz"))).toThrow("duplicate");
  expect(() => parseSha512sums(recipe.replace(patch, "too-short"))).toThrow("Invalid");
});

test("requires a matching APKBUILD revision and upstream version", () => {
  const recipe = "pkgver=8.0.8\npkgrel=0\n";
  expect(() => checkRecipeVersion(recipe, "8.0.8-r0")).not.toThrow();
  expect(() => checkRecipeVersion(recipe, "8.0.8-r1")).toThrow("version mismatch");
  expect(() => checkRecipeVersion(recipe, "8.0.9-r0")).toThrow("version mismatch");
  expect(() => checkRecipeVersion("pkgver=8.0.8\n", "8.0.8-r0")).toThrow("version mismatch");
});

test("freezes a shipped manifest and skips writing for a tag on another commit", () => {
  expect(manifestDecision("head", "other", "missing")).toBe("skip");
  expect(manifestDecision("head", "other", "different")).toBe("skip");
  expect(manifestDecision("head", "head", "different")).toBe("frozen");
  expect(manifestDecision("head", "head", "same")).toBe("keep");
  expect(manifestDecision("head", "head", "missing")).toBe("write");
  expect(manifestDecision("head", undefined, "different")).toBe("write");
});

test("renders the source offer table and preserves prose around it", () => {
  const contact = "https://example.com/issues";
  const file = { url: "https://example.com/source", sha256: "a".repeat(64) };
  const offer: SourceOffer = { contact, components: { SURICATA: { files: [
    { ...file, name: "APKBUILD", kind: "recipe" },
    { ...file, name: "suricata.tar.gz", kind: "upstream" },
    { ...file, name: "fix.patch", kind: "recipe-file" },
    { ...file, name: "fix2.patch", kind: "recipe-file" },
  ] } } };
  const pins = new Map([["SURICATA_VERSION", "8.0.8-r0"], ["SURICATA_LICENCE", "GPL-2.0-only"]]);
  const prose = `To ask, open an issue at ${contact} and name the release.
<!-- BEGIN GENERATED: bun scripts/source-archive.ts render-offer -->
stale table
<!-- END GENERATED -->
Retained footer.
`;
  const rendered = renderOffer(prose, offer, pins);
  expect(rendered).toBe(`To ask, open an issue at ${contact} and name the release.
<!-- BEGIN GENERATED: bun scripts/source-archive.ts render-offer -->

| Component | Version | Licence | Source kept |
| --- | --- | --- | --- |
| suricata | 8.0.8-r0 | GPL-2.0-only | upstream archive, Alpine recipe and 2 patches |

<!-- END GENERATED -->
Retained footer.
`);
  expect(renderOffer(rendered, offer, pins)).toBe(rendered);
  expect(() => renderOffer(rendered.replace(contact, "https://example.com/old"), offer, pins)).toThrow("contact");
});
