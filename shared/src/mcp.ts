import { z } from "zod";

export const MCP_PATH = "/mcp";
export const McpSettingsSchema = z.strictObject({ enabled: z.boolean() });
export type McpSettings = z.infer<typeof McpSettingsSchema>;
