import { IdSchema } from "@npc/shared";
import { createFileSystem } from "../adapters/fs";

export interface ReloadObservation {
  prepare(): void;
  errorLog(): Buffer;
  workers(pid: number): number[];
}
export const reloadObservation: ReloadObservation = {
  prepare() { createFileSystem({ writable: ["/run/nginx"], readOnlyFiles: [] }).mkdir("/run/nginx"); },
  errorLog() {
    return createFileSystem({ writable: [], readOnlyFiles: ["/run/nginx/error.log"] }).readFile("/run/nginx/error.log");
  },
  workers(pid) {
    const path = `/proc/${IdSchema.parse(pid)}/task/${pid}/children`;
    const text = createFileSystem({ writable: [], readOnlyFiles: [path] }).readText(path);
    return text.trim().split(/\s+/).filter(Boolean).map((value) => IdSchema.parse(Number(value)));
  },
};
