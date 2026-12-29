/* eslint-disable security/detect-non-literal-fs-filename -- Paths are discovered only under the fixed, local UI source root. */
import { readFileSync, readdirSync } from 'node:fs';
import { resolve, relative } from 'node:path';
import ts from 'typescript';
import { ASTWithSource, Binary, BindingPipe, Conditional, Interpolation, LiteralPrimitive, ParenthesizedExpression, RecursiveAstVisitor, TmplAstRecursiveVisitor, parseTemplate, tmplAstVisitAll } from '@angular/compiler';
import type { AST, TmplAstBoundAttribute, TmplAstBoundText, TmplAstText, TmplAstTextAttribute } from '@angular/compiler';
import { describe, expect, it } from 'vitest';
import { AdvisoryStatusSchema, ChannelKindSchema, DeliveryModeSchema, EventTypeSchema, IntelSourceKindSchema, OutboxStatusSchema, SeveritySchema, WafModeSchema, grammarMessages } from '@npc/shared';
import { advisoryStatusLabel, eventTypeLabel, languages, outboxStatusLabel, severityLabel } from '@npc/shared';
import { en } from './en';
import { ja } from './ja';
import { zhTW } from './zh-TW';

const identifiers = new Set(['N', 'Menshen', 'nginx', 'CrowdSec', 'Telegram', 'Cloudflare', 'Cloudflare Turnstile', 'GeoIP', 'DB-IP', 'DB-IP Lite', 'HTTP', 'HTTPS', 'HTTP/3', 'TCP', 'UDP', 'TLS', 'HSTS', 'STARTTLS', 'ECDSA P-256', 'ECDSA P-384', 'RSA 2048', 'RSA 4096', 'ACME HTTP-01', 'ACME DNS-01', '4xx', '5xx', '≈ p95', 'B', 'ms', 'ID', 'PID', '/healthz']);
const visibleAttributes = new Set(['title', 'placeholder', 'aria-label', 'data-label', 'label', 'hint', 'caption', 'emptyMessage', 'confirmLabel']);
const needsTranslation = (value: string) => /[A-Za-z]/.test(value) && !identifiers.has(value.trim());
const dictionary = new Map<string, string>(Object.entries(zhTW));
const appRoot = resolve('src/app');
const sourceFiles = readdirSync(appRoot, { recursive: true }).filter((file): file is string => typeof file === 'string' && file.endsWith('.ts') && !/\.(spec|testing)\.ts$/.test(file) && !file.endsWith('/testing.ts') && !file.includes('test-fixtures')).map(file => resolve(appRoot, file));

function outputKeys(ast: AST, keys: Set<string>): void {
  if (ast instanceof ASTWithSource) outputKeys((ast as ASTWithSource<AST>).ast, keys);
  else if (ast instanceof ParenthesizedExpression) outputKeys(ast.expression, keys);
  else if (ast instanceof LiteralPrimitive && typeof ast.value === 'string' && ast.value.trim()) { if (needsTranslation(ast.value)) keys.add(ast.value); }
  else if (ast instanceof Conditional) { outputKeys(ast.trueExp, keys); outputKeys(ast.falseExp, keys); }
  else if (ast instanceof Binary && ['??', '||', '+'].includes(ast.operation)) { outputKeys(ast.left, keys); outputKeys(ast.right, keys); }
}
class ExpressionCoverage extends RecursiveAstVisitor {
  constructor(private readonly errors: string[], private readonly keys: Set<string>) { super(); }
  override visitPipe(ast: BindingPipe): void {
    if (ast.name === 't') { outputKeys(ast.exp, this.keys); ast.exp.visit(this, true); }
    else ast.exp.visit(this, false);
    ast.args.forEach(arg => { arg.visit(this, false); });
  }
  override visitLiteralPrimitive(ast: LiteralPrimitive, translated: boolean): void {
    if (!translated && typeof ast.value === 'string' && needsTranslation(ast.value)) this.errors.push(`Untranslated bound literal: ${ast.value}`);
  }
  override visitConditional(ast: Conditional, translated: boolean): void { ast.trueExp.visit(this, translated); ast.falseExp.visit(this, translated); }
  override visitBinary(ast: Binary, translated: boolean): void {
    if (['??', '||', '+'].includes(ast.operation)) { ast.left.visit(this, translated); ast.right.visit(this, translated); }
  }
  override visitCall(): void { }
}
function scanTemplate(template: string, name: string) {
  const errors: string[] = [], keys = new Set<string>();
  const expressions = new ExpressionCoverage(errors, keys);
  class Coverage extends TmplAstRecursiveVisitor {
    override visitText(node: TmplAstText): void { if (needsTranslation(node.value)) errors.push(`Bare text: ${node.value.trim()}`); }
    override visitTextAttribute(node: TmplAstTextAttribute): void {
      if (visibleAttributes.has(node.name) && needsTranslation(node.value)) errors.push(`Bare ${node.name}: ${node.value}`);
    }
    override visitBoundText(node: TmplAstBoundText): void {
      const ast: AST = node.value instanceof ASTWithSource ? (node.value as ASTWithSource<AST>).ast : node.value;
      if (ast instanceof Interpolation) {
        ast.strings.forEach(value => { if (needsTranslation(value)) errors.push(`Bare interpolated prose: ${value.trim()}`); });
        ast.expressions.forEach(expression => { expression.visit(expressions, false); });
      }
    }
    override visitBoundAttribute(node: TmplAstBoundAttribute): void { if (visibleAttributes.has(node.name)) node.value.visit(expressions, false); }
  }
  const parsed = parseTemplate(template, name, { preserveWhitespaces: true });
  if (parsed.errors) errors.push(...parsed.errors.map(error => error.toString()));
  tmplAstVisitAll(new Coverage(), parsed.nodes);
  return { errors, keys };
}
function templates() {
  const result: { name: string; text: string }[] = [];
  for (const file of readdirSync(appRoot, { recursive: true }).filter((file): file is string => typeof file === 'string' && file.endsWith('.html'))) result.push({ name: file, text: readFileSync(resolve(appRoot, file), 'utf8') });
  for (const file of sourceFiles) {
    const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
    const walk = (node: ts.Node): void => {
      if (ts.isPropertyAssignment(node) && node.name.getText(source) === 'template' && ts.isStringLiteralLike(node.initializer)) result.push({ name: relative(appRoot, file), text: node.initializer.text });
      ts.forEachChild(node, walk);
    }; walk(source);
  }
  return result;
}

describe('translation coverage across all component templates and source strings', () => {
  it('rejects bare English text, accessible attributes and bound output literals (including inline templates and switch cases)', () => {
    const all = templates();
    const violations = all.flatMap(template => scanTemplate(template.text, template.name).errors.map(error => `${template.name}: ${error}`));
    expect(violations).toEqual([]);
    expect(all.length).toBeGreaterThan(40);
    expect(scanTemplate('<button title="Delete">Delete</button>', 'regression').errors).toHaveLength(2);
    expect(scanTemplate('@switch (state) { @case (1) { <p>Untranslated case</p> } }', 'regression').errors).toHaveLength(1);
    expect(scanTemplate('<p>{{ busy ? "Saving…" : "Save" }}</p>', 'regression').errors).toHaveLength(2);
  });
  it('has a zh-TW entry for every literal translation key and TypeScript UI source string', () => {
    const keys = new Set(templates().flatMap(template => [...scanTemplate(template.text, template.name).keys]));
    for (const file of sourceFiles.filter(file => !/\/(?:zh-TW|en|ja)(?:\.(?:certificates|security|operations|admin|overview|waf|logs|proposals|health))?\.ts$/.test(file) && !file.endsWith('coverage.spec.ts'))) {
      const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
      const add = (node: ts.Node | undefined): void => {
        if (node && ts.isStringLiteralLike(node) && needsTranslation(node.text)) keys.add(node.text);
      };
      const walk = (node: ts.Node): void => {
        if (ts.isCallExpression(node)) {
          const callee = node.expression.getText(source);
          if (callee === 'message' || callee === 'translate' || callee.endsWith('.t') || callee.endsWith('toasts.show') || /(?:notice|error|fileError|hostError)\.set$/.test(callee)) add(node.arguments[0]);
          if (callee === 'Error' || callee === 'ApiClientError') add(node.arguments[callee === 'ApiClientError' ? 1 : 0]);
        }
        if (ts.isNewExpression(node) && ['Error', 'ApiClientError'].includes(node.expression.getText(source))) add(node.arguments?.[node.expression.getText(source) === 'ApiClientError' ? 1 : 0]);
        if (ts.isPropertyAssignment(node) && ['title', 'label', 'message', 'confirmLabel'].includes(node.name.getText(source))) add(node.initializer);
        ts.forEachChild(node, walk);
      }; walk(source);
    }
    const missing = [...keys].filter(key => !dictionary.has(key)).sort();
    expect(missing).toEqual([]);
  });
  it('covers selectable and server-provided enum labels without changing their transport values', () => {
    const keys = [...Object.values(grammarMessages), ...[IntelSourceKindSchema, DeliveryModeSchema, ChannelKindSchema, WafModeSchema].flatMap(schema => schema.options)];
    expect(keys.filter(key => !dictionary.has(key))).toEqual([]);
    const catalogLabels = [
      ...SeveritySchema.options.map(value => [value, severityLabel(value, 'zh-TW'), severityLabel(value, 'en'), severityLabel(value, 'ja')]),
      ...AdvisoryStatusSchema.options.map(value => [value, advisoryStatusLabel(value, 'zh-TW'), advisoryStatusLabel(value, 'en'), advisoryStatusLabel(value, 'ja')]),
      ...EventTypeSchema.options.map(value => [value, eventTypeLabel(value, 'zh-TW'), eventTypeLabel(value, 'en'), eventTypeLabel(value, 'ja')]),
      ...OutboxStatusSchema.options.map(value => [value, outboxStatusLabel(value, 'zh-TW'), outboxStatusLabel(value, 'en'), outboxStatusLabel(value, 'ja')]),
    ];
    expect(languages).toEqual(['zh-TW', 'en', 'ja']);
    for (const [value, zh, en, japanese] of catalogLabels) {
      expect(zh, value).toMatch(/\p{Script=Han}/u);
      expect(en, value).toMatch(/[A-Za-z]/);
      expect(japanese, value).toMatch(/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u); expect(japanese, value).not.toBe(en);
    }
  });
  it('has a Japanese text with the same parameters for every key, in Japanese typography', () => {
    const parameters = (text: string) => (text.match(/\{[A-Za-z][A-Za-z0-9_]*\}/g) ?? []).sort();
    const problems: string[] = [];
    expect(Object.keys(ja).sort()).toEqual(Object.keys(zhTW).sort());
    for (const [key, text] of Object.entries(ja)) {
      const chinese = dictionary.get(key);
      if (parameters(key).join() !== parameters(text).join()) problems.push(`Parameters differ: ${key}`);
      if (chinese !== key && text === key && key !== 'Bouncer') problems.push(`Not translated: ${key}`);
      if (/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}ー][A-Za-z0-9]|[A-Za-z0-9][\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u.test(text)) problems.push(`Space missing: ${text}`);
    }
    expect(problems).toEqual([]);
  });
  it('shows no internal identifier in English', () => {
    const identifiers = Object.keys(zhTW).filter(key => /^[a-z0-9]+_[a-z0-9_]+$|^[a-z]+[A-Z][A-Za-z]*$/.test(key) && key !== 'nginx_org');
    expect(identifiers.filter(key => !(key in en))).toEqual([]);
  });
});
