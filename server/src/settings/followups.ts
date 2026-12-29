import { join } from "node:path";
import type { Settings, SettingsPatch, ApplyResult } from "@npc/shared";
import type { CrowdsecArea } from "../crowdsec/area";
import type { FileSystem } from "../adapters/fs";
import type { ConfigEngine } from "../nginx/engine";
import type { Principal } from "../auth";
import { ApiError, engineActor } from "../hosts/http";
import { atomicFile } from "../security/download";
import type { createSettingsStore } from "./service";

export function createSettingsFollowups(deps: { store: ReturnType<typeof createSettingsStore>; engine: ConfigEngine;
  files: FileSystem; crowdsecDir: string; crowdsec: () => Pick<CrowdsecArea, "registerCapi"> }) {
  let running = false;
  return async (input: SettingsPatch, actor: Principal, audit: (before: Settings, after: Settings, outcome?: string) => void,
    reauthorize: () => Promise<void>) => {
    if (running) throw new ApiError(409, "conflict", "Settings operation already running");
    running = true;
    const before = deps.store.read();
    const path = join(deps.crowdsecDir, "online_api_credentials.yaml");
    let credentials: Buffer | null = null;
    let communityChanged = false;
    const restoreCredentials = () => { if (credentials) atomicFile(deps.files, path, credentials); else deps.files.remove(path); };
    try {
      const preview = deps.store.preview(input);
      communityChanged = before.security.communityBlocklist !== preview.item.security.communityBlocklist;
      if (communityChanged) credentials = deps.files.exists(path) ? deps.files.readFile(path) : null;
      if (communityChanged && preview.item.security.communityBlocklist) {
        try { await deps.crowdsec().registerCapi(); }
        catch {
          restoreCredentials(); audit(before, before, "CAPI registration failed; settings unchanged");
          return { item: before, apply: { generationId: null, status: "failed" as const, error: "CAPI registration failed; settings unchanged" } };
        }
      }
      try { await reauthorize(); }
      catch (error) { if (communityChanged) restoreCredentials(); throw error; }
      let saved;
      try { saved = deps.store.patch(input, audit); }
      catch (error) { if (communityChanged) restoreCredentials(); throw error; }
      const relevantSecurity = (settings: Settings) => ({ ...settings.security, passkeyLogin: true });
      const renderChanged = before.logs.enabled !== saved.item.logs.enabled || JSON.stringify(before.nginx) !== JSON.stringify(saved.item.nginx) ||
        JSON.stringify(relevantSecurity(before)) !== JSON.stringify(relevantSecurity(saved.item)) ||
        (input.security?.captchaSecretKey !== undefined && saved.nginxChanged);
      let apply: ApplyResult = renderChanged ? await deps.engine.apply("settings.update", engineActor(actor)) : { generationId: null, status: "unchanged" };
      if (communityChanged && (apply.status === "failed" || apply.status === "rolled_back")) {
        deps.store.patch({ security: { communityBlocklist: before.security.communityBlocklist } },
          (previous, restored) => audit(previous, restored, "Community blocklist activation failed; opt-in rolled back"));
        restoreCredentials();
        const rollback = await deps.engine.apply("security.community.rollback", engineActor(actor));
        apply = { ...apply, status: rollback.status === "applied" || rollback.status === "unchanged" ? "rolled_back" : "failed",
          error: "Community blocklist activation failed; opt-in restored" };
      } else if (communityChanged && !saved.item.security.communityBlocklist) {
        deps.files.remove(path);
      }
      return { item: deps.store.read(), apply };
    } finally { running = false; }
  };
}
