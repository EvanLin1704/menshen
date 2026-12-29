import { goldenModels } from "../fixtures";
import { securityModels } from "./security.fixtures";
import type { RenderModel } from ".";

export function crowdsecModels(): Map<string, RenderModel> {
  const models = new Map<string, RenderModel>();
  for (const name of ["proxy-http", "proxy-tls-no-http3", "redirect-http", "redirect-tls", "dead-http", "dead-tls",
    "default-close_444", "default-not_found", "default-redirect", "default-landing"]) {
    const model: RenderModel = goldenModels().get(name)!;
    model.crowdsec = { enabled: true, apiKey: "fixture-bouncer-key-0123456789" };
    for (const host of [...model.proxyHosts, ...model.redirectionHosts, ...model.deadHosts]) host.wafMode = "block";
    models.set(name, model);
  }
  const captcha = structuredClone(models.get("proxy-tls-no-http3")!);
  captcha.proxyHosts[0]!.wafRemediation = "captcha";
  captcha.settings.security.captcha = { provider: "turnstile", siteKey: "fixture-site-key" };
  captcha.crowdsec = { ...captcha.crowdsec, settings: captcha.settings.security, captchaSecret: "fixture-secret-key" };
  models.set("proxy-captcha", captcha);
  const mtls = securityModels().get("mtls")!;
  mtls.crowdsec = { enabled: true, apiKey: "fixture-bouncer-key-0123456789" };
  models.set("proxy-mtls", mtls);
  return models;
}
