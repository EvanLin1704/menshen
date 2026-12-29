import { describe, expect, test } from "bun:test";
import { fileKind, removeComments, unwantedComments } from "./check-comments";

describe("comment check", () => {
  test("checks TypeScript trivia outside strings, templates and regex literals", () => {
    const source = [
      'const string = "https://example.test/* literal */";',
      'const pattern = /[//]\\/*literal/;',
      'const template = `https://example.test/${String(/* inline */ 1)}//tail`;',
      'const nested = `prefix${`https://example.test/${pattern}`}/* literal */`;',
    ].join("\n");
    const ranges = unwantedComments("example.ts", "typescript", source);
    expect(ranges.map(({ pos, end }) => source.slice(pos, end))).toEqual(["/* inline */"]);
    expect(removeComments(source, ranges)).toBe(source);
  });

  test("keeps tool directives, attribution and action version pins", () => {
    const source = [
      '#!/usr/bin/env bun',
      '/// <reference types="bun-types" />',
      '/* eslint-disable no-restricted-syntax -- Explanation. */',
      '// Copyright 2026 Example Project (MIT).',
      '// @ts-expect-error Intentional type error.',
      'const value: number = "text";',
      '/* eslint-enable no-restricted-syntax */',
    ].join("\n");
    expect(unwantedComments("example.ts", "typescript", source)).toEqual([]);
    const pin = `- uses: 'actions/checkout@${"a".repeat(40)}' # v7.0.1`;
    const yaml = `${pin}\nname: release # v7.0.1\n`;
    expect(removeComments(yaml, unwantedComments(".github/workflows/example.yml", "yaml", yaml)))
      .toBe(`${pin}\nname: release\n`);
  });

  test("reports and removes JSDoc and trailing comments with their surrounding whitespace", () => {
    const source = "/** Intro. */\r\n\r\nfunction run() {\r\n  /** Detail. */\r\n\r\n  const value = 1;  // Trailing.\r\n\r\n  // Standalone.\r\n\r\n  return value;\r\n}\r\n";
    const ranges = unwantedComments("example.ts", "typescript", source);
    expect(ranges.map(({ pos, end }) => source.slice(pos, end))).toEqual([
      "/** Intro. */", "/** Detail. */", "// Trailing.", "// Standalone.",
    ]);
    expect(removeComments(source, ranges)).toBe("function run() {\r\n  const value = 1;\r\n\r\n  return value;\r\n}\r\n");
  });

  test("keeps quoted shell hashes and heredoc bodies", () => {
    const values = `printf '%s' 'x # y' "# z" x\\ #word "$(printf '%s' "x # nested")"\n`;
    const source = `#!/bin/bash\n${values}cat <<-'END' # Remove.\n\t# Keep as data.\n\tEND\n# Remove too.\n`;
    expect(removeComments(source, unwantedComments("example.sh", "shell", source)))
      .toBe(`#!/bin/bash\n${values}cat <<-'END'\n\t# Keep as data.\n\tEND\n`);
  });

  test("checks Python, CSS and C comments outside literals", () => {
    const examples = [
      ["example.py", 'text = """\n# Data.\n"""  # Remove.\n', 'text = """\n# Data.\n"""\n'],
      ["example.css", 'a { content: "/* data */"; } /* Remove. */\n', 'a { content: "/* data */"; }\n'],
      ["example.c", 'char *text = "// data"; // Remove.\n', 'char *text = "// data";\n'],
    ] as const;
    for (const [path, source, expected] of examples) {
      const kind = fileKind(path);
      expect(kind).toBeDefined();
      if (kind) expect(removeComments(source, unwantedComments(path, kind, source))).toBe(expected);
    }
  });

  test("keeps literal hashes in YAML quoted and block scalars", () => {
    const yaml = "name: 'it''s # data'\nrun: |\n  # also data\n  echo done\n# Remove.\n";
    expect(removeComments(yaml, unwantedComments(".github/workflows/example.yml", "yaml", yaml)))
      .toBe("name: 'it''s # data'\nrun: |\n  # also data\n  echo done\n");
  });

  test("excludes protected directories from the scan", () => {
    expect(fileKind("server/src/fixtures/example.ts")).toBeUndefined();
    expect(fileKind("server/migrations/migrate.ts")).toBeUndefined();
    expect(fileKind("image/rootfs/runtime.sh")).toBeUndefined();
    expect(fileKind("ui/src/__golden__/example.css")).toBeUndefined();
    expect(fileKind(".github/workflows/ci.yml")).toBe("yaml");
  });
});
