import { AdvisoryIdSchema, HttpUrl, TimestampSchema, VersionTextSchema, z } from "@npc/shared";
import type { IntelSourceKind, Severity } from "@npc/shared";
import type { VersionRange } from "../matching";
export interface ReleaseFinding { component: string; version: string; publishedAt: string | null; url: string | null; prerelease?: boolean }
export interface AdvisoryFinding { id: string; component: string; source: IntelSourceKind; summary: string; severity: Severity; package?: string;
  cvss: number | null; url: string | null; publishedAt: string | null; ranges: VersionRange[]; affected: string }
export interface Extraction { releases?: ReleaseFinding[]; advisories?: AdvisoryFinding[] }
export interface Context { component: string; version: string; url: string; now: Date }
export const plain = (value: string, limit = 500) => value.replace(/<[^>]*>/g, " ").replace(/\p{C}/gu, " ").replace(/\s+/g, " ").trim().slice(0, limit);
export function text(bytes: Uint8Array): string { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
export function json<T extends z.ZodType>(bytes: Uint8Array, schema: T): z.output<T> { return schema.parse(JSON.parse(text(bytes)) as unknown); }
export const date = (value: string | null | undefined): string | null => value ? TimestampSchema.parse(new Date(
  /^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(value) ? value + "Z" : value).toISOString()) : null;
export const url = (value: string): string => HttpUrl.parse(value);
export const id = (value: string): string => AdvisoryIdSchema.parse(value);
export const ver = (value: string): string => VersionTextSchema.parse(value);
export const rangesText = (ranges: VersionRange[]) => plain(ranges.map((range) => range.exact ?? [range.introduced && `>=${range.introduced}`, range.fixed && `<${range.fixed}`,
  range.lastAffected && `<=${range.lastAffected}`, range.limit && `<${range.limit}`].filter(Boolean).join(" ")).join(" || "), 200);
