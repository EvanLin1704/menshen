import { IdSchema, z } from "@npc/shared";

export const alertsCsvHeader = ["id", "scope", "value", "reason", "country", "as", "decisions", "created_at", "kind"];
const cell = z.string().max(65536);
export const csvId = z.string().regex(/^[1-9][0-9]*(?![\s\S])/).transform(Number).pipe(IdSchema);
const rowSchema = z.tuple([csvId,
  cell, cell, cell, cell, cell, cell, z.iso.datetime(), cell]);

export function readRawCsv<T>(csv: string, header: readonly string[], schema: z.ZodType<T>, visit: (row: T) => void): void {
  if (csv.length > 8 * 1024 * 1024 || Buffer.byteLength(csv) > 8 * 1024 * 1024) throw new Error("CSV exceeds output limit");
  let field = "", row: string[] = [], quoted = false, closed = false, first = true;
  const finishField = () => {
    row.push(field); field = ""; closed = false;
    if (row.length > header.length) throw new Error("Invalid CSV column count");
  };
  const finishRow = () => {
    finishField();
    if (first) {
      if (row.length !== header.length || row.some((value, index) => value !== header.at(index))) throw new Error("Invalid CSV header");
      first = false;
    } else visit(schema.parse(row));
    row = [];
  };
  for (let i = 0; i < csv.length; i++) {
    const char = csv.at(i)!;
    if (quoted) {
      if (char === '"') {
        if (csv.at(i + 1) === '"') { field += '"'; i++; }
        else { quoted = false; closed = true; }
      } else field += char;
    } else if (char === ",") finishField();
    else if (char === "\n") finishRow();
    else if (char === "\r" && csv.at(i + 1) === "\n") { finishRow(); i++; }
    else if (char === '"' && !field && !closed) quoted = true;
    else {
      if (closed || char === '"' || char === "\r") throw new Error("Invalid CSV field");
      field += char;
    }
    if (field.length > 65536) throw new Error("CSV field exceeds limit");
  }
  if (quoted) throw new Error("Unclosed CSV field");
  if (field || row.length || closed) finishRow();
  if (first) throw new Error("Missing CSV header");
}

export function countRawAlerts(csv: string, scenarioPrefix?: string): number {
  let count = 0;
  readRawCsv(csv, alertsCsvHeader, rowSchema, (row) => { if (scenarioPrefix === undefined || row[3].startsWith(scenarioPrefix)) count++; });
  return count;
}

const alertSchema = rowSchema.transform(([id, scope, value, reason, , , , createdAt, kind]) =>
  ({ id, scope, value, reason, createdAt, kind }));
export type RawAlert = z.infer<typeof alertSchema>;
export function parseRawAlerts(csv: string): RawAlert[] {
  const rows: RawAlert[] = [];
  readRawCsv(csv, alertsCsvHeader, alertSchema, (row) => { rows.push(row); });
  return rows;
}
