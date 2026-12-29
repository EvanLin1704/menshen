import { resolve } from "node:path";
import ts from "typescript";

type FileKind = "typescript" | "css" | "c" | "shell" | "python" | "dockerfile" | "yaml" | "conf";
type Range = { pos: number; end: number };

export function fileKind(path: string): FileKind | undefined {
  if (/^(?:ai|docs|data|release|server\/migrations|image\/(?:rootfs|licenses))\//u.test(path)) return;
  if (/(?:^|\/)(?:fixtures|__golden__|__snapshots__|node_modules)\//u.test(path)) return;
  if (/\.(?:md|json|LICENSE)$/u.test(path) || /(?:^|\/)compose[^/]*\.yaml$/u.test(path)) return;
  if (/\.(?:ts|mjs|js)$/u.test(path)) return "typescript";
  if (path.endsWith(".css")) return "css";
  if (path.endsWith(".c")) return "c";
  if (path.endsWith(".sh") || path === "image/versions.env") return "shell";
  if (path.endsWith(".py")) return "python";
  if (path === "image/Dockerfile") return "dockerfile";
  if (path.startsWith(".github/") && path.endsWith(".yml")) return "yaml";
  if (/^image\/scripts\/[^/]+\.conf$/u.test(path)) return "conf";
}

function typescriptComments(path: string, source: string): Range[] {
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest);
  const ranges = new Map<number, Range>();
  let previousEnd = 0;
  function visit(node: ts.Node) {
    if (ts.isJSDoc(node)) return;
    const children = node.getChildren(file);
    if (children.length) {
      children.forEach(visit);
    } else if (node.kind <= ts.SyntaxKind.LastToken) {
      const start = node.getStart(file);
      if (previousEnd < start) {
        for (const range of ts.getLeadingCommentRanges(source, previousEnd) ?? []) {
          if (range.end <= start) ranges.set(range.pos, range);
        }
        for (const range of ts.getTrailingCommentRanges(source, previousEnd) ?? []) {
          if (range.end <= start) ranges.set(range.pos, range);
        }
      }
      previousEnd = node.end;
    }
  }
  visit(file);
  return [...ranges.values()].sort((a, b) => a.pos - b.pos);
}

function slashComments(source: string, kind: "css" | "c"): Range[] {
  const ranges: Range[] = [];
  let quote = "";
  const unquotedUrl = /url\([ \t\r\n]*(?![ \t\r\n"'])(?:\\[\s\S]|[^\\)\r\n])*\)/iyu;
  for (let pos = 0; pos < source.length; pos++) {
    const char = source.charAt(pos);
    if (char === "\\") {
      pos++;
    } else if (quote) {
      if (char === quote) quote = "";
    } else if (char === "'" || char === '"') {
      quote = char;
    } else if (source.startsWith("/*", pos)) {
      const close = source.indexOf("*/", pos + 2);
      const end = close < 0 ? source.length : close + 2;
      ranges.push({ pos, end });
      pos = end - 1;
    } else if (kind === "c" && source.startsWith("//", pos)) {
      let newline = source.indexOf("\n", pos + 2);
      while (newline >= 0 && /\\\r?$/u.test(source.slice(newline - 2, newline))) {
        newline = source.indexOf("\n", newline + 1);
      }
      const end = newline < 0 ? source.length : newline - Number(source.charAt(newline - 1) === "\r");
      ranges.push({ pos, end });
      pos = end - 1;
    } else if (kind === "css" && (char === "u" || char === "U")) {
      unquotedUrl.lastIndex = pos;
      if (unquotedUrl.test(source)) pos = unquotedUrl.lastIndex - 1;
    }
  }
  return ranges;
}

function hashComments(source: string, kind: FileKind): Range[] {
  const ranges: Range[] = [];
  const heredocs: { delimiter: string; stripTabs: boolean }[] = [];
  const heredoc = /<<(-?)[ \t]*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][\w-]*))/yu;
  const shell = kind === "shell" || kind === "dockerfile";
  const substitutions: { quote: string; depth: number }[] = [];
  let quote = "";
  let scalarIndent: number | undefined;
  let offset = 0;
  for (const line of source.split("\n")) {
    const start = offset;
    offset += line.length + 1;
    const body = line.replace(/\r$/u, "");
    const activeHeredoc = heredocs[0];
    if (activeHeredoc) {
      const candidate = activeHeredoc.stripTabs ? body.replace(/^\t+/u, "") : body;
      if (candidate === activeHeredoc.delimiter) heredocs.shift();
      continue;
    }
    const indent = body.length - body.trimStart().length;
    if (scalarIndent !== undefined) {
      if (indent > scalarIndent || !body.trim()) continue;
      scalarIndent = undefined;
    }
    let codeEnd = body.length;
    let escaped = -1;
    for (let pos = 0; pos < body.length; pos++) {
      const char = body.charAt(pos);
      if (char === "\\" && !(shell && quote === "'") && (kind !== "yaml" || quote === '"')) {
        pos++;
        escaped = pos;
      } else if (shell && (quote === "" || quote === '"') && body.startsWith("$(", pos) && !body.startsWith("$((", pos)) {
        substitutions.push({ quote, depth: 1 });
        quote = "";
        pos++;
      } else if (quote) {
        if (kind === "yaml" && quote === "'" && body.startsWith("''", pos)) {
          pos++;
        } else if (body.startsWith(quote, pos)) {
          pos += quote.length - 1;
          quote = "";
        }
      } else if (substitutions.length && (char === "(" || char === ")")) {
        const substitution = substitutions.at(-1);
        if (substitution && (substitution.depth += char === "(" ? 1 : -1) === 0) {
          quote = substitution.quote;
          substitutions.pop();
        }
      } else if (char === "'" || char === '"' || (shell && char === "`")) {
        if (kind === "yaml" && pos > 0 && !/[\s:[{,]/u.test(body.charAt(pos - 1))) continue;
        quote = kind === "python" && (body.startsWith("'''", pos) || body.startsWith('"""', pos))
          ? body.slice(pos, pos + 3) : char;
        pos += quote.length - 1;
      } else if (char === "#" && (pos === indent || (kind !== "dockerfile" && escaped !== pos - 1 && /[ \t]/u.test(body.charAt(pos - 1))))) {
        ranges.push({ pos: start + pos, end: start + body.length });
        codeEnd = pos;
        break;
      } else if (shell && body.startsWith("<<", pos)) {
        if (body.startsWith("<<<", pos)) {
          pos += 2;
          continue;
        }
        heredoc.lastIndex = pos;
        const match = heredoc.exec(body);
        const delimiter = match?.[2] ?? match?.[3] ?? match?.[4];
        if (delimiter !== undefined) {
          heredocs.push({ delimiter, stripTabs: match?.[1] === "-" });
          pos = heredoc.lastIndex - 1;
        }
      }
    }
    if (kind === "yaml" && !quote && /(?:^|[ \t])(?:[|>][1-9+-]{0,2})[ \t]*$/u.test(body.slice(0, codeEnd))) {
      scalarIndent = indent;
    }
  }
  return ranges;
}

export function commentRanges(path: string, kind: FileKind, source: string): Range[] {
  if (kind === "typescript") return typescriptComments(path, source);
  if (kind === "css" || kind === "c") return slashComments(source, kind);
  return hashComments(source, kind);
}

function keepComment(kind: FileKind, source: string, { pos, end }: Range): boolean {
  const text = source.slice(pos, end);
  if (pos === 0 && text.startsWith("#!")) return true;
  if (kind === "typescript" && /^\/\/\/\s*<reference\b/u.test(text)) return true;
  const content = text.replace(/^(?:\/\*+|\/\/|#)\s*/u, "");
  if (/\b(?:Copyright|SPDX)\b/u.test(content)) return true;
  if (/^(?:eslint-(?:disable(?:-next-line|-line)?|enable)\b|@ts-expect-error\b)/u.test(content)) return true;
  if (text.startsWith("#") && /^(?:shellcheck\b|noqa\b|type:[ \t]*ignore\b|pragma\b)/u.test(content)) return true;
  if (kind === "dockerfile" && /^(?:syntax|escape|check)=/u.test(content)) {
    return source.slice(0, pos).split("\n").every(line => !line.trim() || /^#\s*(?:syntax|escape|check)=/u.test(line));
  }
  if (kind === "yaml" && /^v?\d[.\w+-]*\s*$/u.test(content)) {
    const before = source.slice(source.lastIndexOf("\n", pos - 1) + 1, pos).trim();
    const property = before.replace(/^- +/u, "");
    if (!property.startsWith("uses:")) return false;
    let value = property.slice("uses:".length).trimStart();
    if (value.startsWith('"') && value.endsWith('"') || value.startsWith("'") && value.endsWith("'")) {
      value = value.slice(1, -1);
    }
    const at = value.lastIndexOf("@");
    return at > 0 && !/[\s@]/u.test(value.slice(0, at)) && /^[a-f\d]{40}$/iu.test(value.slice(at + 1));
  }
  return false;
}

export function unwantedComments(path: string, kind: FileKind, source: string): Range[] {
  return commentRanges(path, kind, source).filter(range => !keepComment(kind, source, range));
}

export function removeComments(source: string, ranges: readonly Range[]): string {
  for (const { pos, end } of [...ranges].reverse()) {
    const lineStart = pos === 0 ? 0 : source.lastIndexOf("\n", pos - 1) + 1;
    const lineBreak = source.indexOf("\n", end);
    const nextLine = lineBreak < 0 ? source.length : lineBreak + 1;
    const suffix = source.slice(end, nextLine);
    if (suffix.trim()) continue;
    const prefix = source.slice(lineStart, pos);
    if (prefix.trim()) {
      const newline = suffix.endsWith("\r\n") ? "\r\n" : suffix.endsWith("\n") ? "\n" : "";
      source = source.slice(0, lineStart) + prefix.trimEnd() + newline + source.slice(nextLine);
      continue;
    }
    const before = source.slice(0, lineStart);
    const after = source.slice(nextLine);
    let blankStart = before.length;
    while (blankStart > 0) {
      const previousLine = blankStart < 2 ? 0 : before.lastIndexOf("\n", blankStart - 2) + 1;
      if (before.slice(previousLine, blankStart).trim()) break;
      blankStart = previousLine;
    }
    let blankEnd = 0;
    for (const line of after.split("\n")) {
      if (line.trim() || blankEnd + line.length >= after.length) break;
      blankEnd += line.length + 1;
    }
    const beforeBlanks = before.slice(0, blankStart);
    if (!beforeBlanks || beforeBlanks.trimEnd().endsWith("{")) {
      source = beforeBlanks + after.slice(blankEnd);
    } else if (blankStart < before.length) {
      source = before + after.slice(blankEnd);
    } else {
      source = before + after;
    }
  }
  return source;
}

async function main(fix: boolean): Promise<number> {
  const git = Bun.which("git");
  if (!git) throw new Error("git is required to list tracked files");
  const cwd = resolve(import.meta.dir, "..");
  const list = Bun.spawn([resolve(git), "ls-files", "-z"], { cwd, stderr: "inherit" });
  const paths = (await new Response(list.stdout).text()).split("\0");
  if (await list.exited !== 0) throw new Error("git ls-files failed");

  let files = 0;
  let count = 0;
  for (const path of new Set(paths)) {
    const kind = fileKind(path);
    if (!kind) continue;
    const file = Bun.file(resolve(cwd, path));
    if (!await file.exists()) continue;
    let source = await file.text();
    let ranges = unwantedComments(path, kind, source);
    if (fix && ranges.length) {
      const fixed = removeComments(source, ranges);
      if (fixed !== source) {
        await Bun.write(file, fixed);
        source = fixed;
        ranges = unwantedComments(path, kind, source);
      }
    }
    for (const { pos, end } of ranges) {
      const line = source.slice(0, pos).split("\n").length;
      console.error(`${path}:${line}: ${source.slice(pos, end).replace(/\s*\r?\n\s*/gu, " ")}`);
    }
    files++;
    count += ranges.length;
  }
  console.info(`Comment check: ${count} disallowed comments in ${files} tracked files checked.`);
  return count ? 1 : 0;
}

if (import.meta.main) {
  const args = Bun.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== "--fix")) {
    console.error("Usage: bun scripts/check-comments.ts [--fix]");
    process.exitCode = 2;
  } else {
    process.exitCode = await main(args[0] === "--fix");
  }
}
