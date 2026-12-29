import { SecuritySettingsSchema, z } from "@npc/shared";

export const CrowdsecRenderContextSchema = z.strictObject({
  enabled: z.boolean(), apiKey: z.string().min(1).max(4096).nullable(),
  settings: SecuritySettingsSchema.optional(),
  captchaSecret: z.string().min(1).max(4096).nullable().optional(),
});
export type CrowdsecRenderContext = z.infer<typeof CrowdsecRenderContextSchema>;
export const BouncerKey = z.string().min(16).max(4096).regex(/^[A-Za-z0-9_+/=-]+$/);
export const disabledContext = (): CrowdsecRenderContext => ({ enabled: false, apiKey: null });
