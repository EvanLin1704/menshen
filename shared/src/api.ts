import { z } from "zod";

export const IdSchema = z.number().int().positive();
export const TimestampSchema = z.string().max(32).datetime();
export const OpaqueCodeSchema = z.string().min(1).max(256).refine((value) => !/[\s\p{Cc}]/u.test(value));
export const OutputTextSchema = z.string().max(65536);

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
function jsonSchema(depth: number): z.ZodType<JsonValue> {
  const scalar = z.union([z.null(), z.boolean(), z.number(), z.string().max(65536)]);
  if (depth === 0) return scalar;
  const child = jsonSchema(depth - 1);
  return z.union([
    scalar,
    z.array(child).max(1000),
    z.record(z.string().max(100), child).refine((value) => Object.keys(value).length <= 1000),
  ]);
}
export const JsonValueSchema = jsonSchema(8);

export enum ApiErrorCode {
  Unauthenticated = "unauthenticated",
  Forbidden = "forbidden",
  Validation = "validation",
  NotFound = "not_found",
  Conflict = "conflict",
  RateLimited = "rate_limited",
  NginxRejected = "nginx_rejected",
  SetupRequired = "setup_required",
  Internal = "internal",
}
export const ApiErrorCodeSchema = z.enum(ApiErrorCode);
export const ApiErrorSchema = z.strictObject({
  error: z.strictObject({
    code: ApiErrorCodeSchema,
    message: z.string().min(1).max(4096),
    details: JsonValueSchema.optional(),
  }),
});

function queryInteger(max: number) {
  return z.union([z.number(), z.string().min(1).max(16).regex(/^[0-9]+(?![\s\S])/).transform(Number)])
    .pipe(z.number().int().min(1).max(max));
}
export const PageQuerySchema = z.strictObject({
  page: queryInteger(Number.MAX_SAFE_INTEGER).default(1),
  perPage: queryInteger(200).default(50),
});
export const IdParamsSchema = z.strictObject({ id: queryInteger(Number.MAX_SAFE_INTEGER) });
export function pageSchema<T extends z.ZodType>(item: T) {
  return z.strictObject({
    items: z.array(item).max(200),
    page: z.number().int().positive(),
    perPage: z.number().int().min(1).max(200),
    total: z.number().int().nonnegative(),
  }).refine((page) => page.items.length <= page.perPage, "items must not exceed perPage");
}

export const ApplyResultSchema = z.strictObject({
  generationId: IdSchema.nullable(),
  status: z.enum(["applied", "rolled_back", "failed", "unchanged"]),
  error: OutputTextSchema.optional(),
  nginxTestOutput: OutputTextSchema.optional(),
});
export function mutationResponseSchema<T extends z.ZodType>(item: T) {
  return z.strictObject({ item, apply: ApplyResultSchema });
}
export const DeleteMutationResponseSchema = mutationResponseSchema(z.null());

export type ApiError = z.infer<typeof ApiErrorSchema>;
export type PageQuery = z.infer<typeof PageQuerySchema>;
export type Page<T> = { items: T[]; page: number; perPage: number; total: number };
export type ApplyResult = z.infer<typeof ApplyResultSchema>;
export type MutationResponse<T> = { item: T; apply: ApplyResult };
