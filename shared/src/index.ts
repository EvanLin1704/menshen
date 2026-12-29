import { z } from "zod";
import { CrowdsecHealthSchema } from "./security";

z.config({ jitless: true });
export { z };

export const HealthzSchema = z.object({
  status: z.literal("ok"),
  version: z.string(),
  uptimeSeconds: z.number().nonnegative(),
  nginx: z.object({
    running: z.boolean(),
    pid: z.number().int().positive().nullable(),
    restarts: z.number().int().nonnegative(),
  }).optional(),
  inventory: z.object({
    nginx: z.string(),
    openssl: z.string(),
    bun: z.string(),
  }).optional(),
  crowdsec: CrowdsecHealthSchema.optional(),
});

export type Healthz = z.infer<typeof HealthzSchema>;

export * from "./grammars";
export * from "./api";
export * from "./auth";
export * from "./hosts";
export * from "./health";
export * from "./mcp";
export * from "./certificates";
export * from "./security";
export * from "./passkeys";
export * from "./intel";
export * from "./notifications";
export * from "./backup";
export * from "./metrics";
export * from "./live";
export * from "./i18n";

export * from "./logs";
export * from "./proposals";
