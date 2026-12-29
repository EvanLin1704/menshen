import { expect, test } from "bun:test";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { emptyModel } from "../nginx/fixtures";
import { renderCrsSetup } from "./appsec";
import { crsDirectory, crsSetupBase } from "./crs-layout";

const rule = (...entries: string[]) => `name: crowdsecurity/crs\nseclang_rules:\n - SecRuleEngine On\nseclang_files_rules:\n${entries.map((entry) => ` - ${entry}\n`).join("")}`;
function layout() {
  const f = createTestLayout(), root = f.config.crowdsecDir;
  const target = join(root, "hub/appsec-rules/crowdsecurity/crs.yaml");
  f.files.mkdir(join(target, "..")); f.files.mkdir(join(root, "appsec-rules")); f.files.mkdir(join(root, "data"));
  return { ...f, root, install(text: string) { f.files.writeText(target, text); f.files.replaceSymlink(target, join(root, "appsec-rules/crs.yaml")); } };
}

test("the CRS directory follows the installed rule set in the old and the versioned hub layout", () => {
  const f = layout();
  try {
    expect(crsDirectory(f.files, f.root)).toBe(join(f.root, "data"));
    f.install(rule("crs-setup.conf", "REQUEST-901-INITIALIZATION.conf"));
    expect(crsDirectory(f.files, f.root)).toBe(join(f.root, "data"));
    f.install(rule("crs/4.0.0-rc1/crs-setup.conf", "crs-plugins/*/*-config.conf", "crs/4.0.0-rc1/REQUEST-901-INITIALIZATION.conf"));
    expect(crsDirectory(f.files, f.root)).toBe(join(f.root, "data/crs/4.0.0-rc1"));
    f.install(rule("crs/4.1.0/crs-setup.conf").replaceAll("\n", "\r\n"));
    expect(crsDirectory(f.files, f.root)).toBe(join(f.root, "data/crs/4.1.0"));
  } finally { f.cleanup(); }
});

test("a rule set without one plain relative crs-setup.conf entry is refused", () => {
  const f = layout();
  try {
    for (const entries of [["REQUEST-901-INITIALIZATION.conf"], ["../crs-setup.conf"], ["/etc/crs-setup.conf"], ["crs/../../crs-setup.conf"],
      ["crs/*/crs-setup.conf"], ["crs/a/crs-setup.conf", "crs/b/crs-setup.conf"], ["my-crs-setup.conf"]]) {
      f.install(rule(...entries)); expect(crsDirectory(f.files, f.root)).toBeNull();
    }
    f.files.writeText(join(f.root, "data/crs.yaml"), rule("crs-setup.conf"));
    f.files.replaceSymlink(join(f.root, "data/crs.yaml"), join(f.root, "appsec-rules/crs.yaml"));
    expect(crsDirectory(f.files, f.root)).toBeNull();
  } finally { f.cleanup(); }
});

test("the setup base is the installed file without earlier tuning, or the seed when the file is missing", () => {
  const f = layout();
  try {
    const path = join(f.root, "data/crs-setup.conf"), seed = join(f.root, "data/seed.conf");
    const settings = emptyModel().settings.security;
    f.files.writeText(seed, "# seed\n");
    expect(crsSetupBase(f.files, path, seed)).toBe("# seed\n");
    f.files.writeText(path, "# upstream\nSecCollectionTimeout 600\n");
    const once = renderCrsSetup(crsSetupBase(f.files, path, seed), settings);
    f.files.writeText(path, once);
    expect(crsSetupBase(f.files, path, seed)).toBe("# upstream\nSecCollectionTimeout 600\n");
    expect(renderCrsSetup(crsSetupBase(f.files, path, seed), settings)).toBe(once);
    expect(once.match(/id:900000,/g)).toHaveLength(1);
  } finally { f.cleanup(); }
});
