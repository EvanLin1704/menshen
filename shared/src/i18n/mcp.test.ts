import { expect, test } from "bun:test";
import { WafCategoryKeySchema } from "../security";
import { auditActions, languages, mcpExplainText, mcpFindingText, mcpHostPlace, mcpPagePlace, wafCategoryText } from ".";

const chinese = /\p{Script=Han}/u, japanese = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u, kana = /[\p{Script=Hiragana}\p{Script=Katakana}]/u;
test("MCP texts exist in every language, English texts carry no Chinese or Japanese, and Chinese texts no kana", () => {
  for (const lang of languages) {
    const texts = [
      mcpExplainText.waf({ rules: ["942100"], targets: ["ARGS:q", "ARGS:n"], captcha: true, fromAlert: true, crsRemedy: true, elsewhere: ["942100"], named: ["crowdsecurity/x"], severalTargets: true, noExclusions: true }, lang),
      mcpExplainText.ban({ value: "192.0.2.1", type: "captcha", origin: "cscli", reason: "crowdsecurity/x", expiresAt: "2026-12-25T10:00:00.000Z", logged: true }, lang),
      mcpExplainText.stoppedUnknown({ alertsUnavailable: true, alertsTruncated: true, decisionsUnavailable: true, laterDecision: true, anonymised: true, community: true, failClosed: true }, lang),
      mcpExplainText.checkInterrupted(499, lang), mcpExplainText.checkInterrupted(500, lang), mcpExplainText.rateLimit(null, lang), mcpExplainText.rateLimit("strict", lang), mcpExplainText.bodyTooLarge(lang),
      mcpExplainText.access({ status: 403, rules: ["access_list", "forward_auth", "admin_allow_list"], country: null, countryBlocks: false, advanced: true }, lang), mcpExplainText.access({ status: 403, rules: ["country"], country: null, countryBlocks: true, advanced: false }, lang),
      mcpExplainText.upstreamAnswered(403, lang), mcpExplainText.upstreamDown(502, lang), mcpExplainText.upstreamDown(504, lang), mcpExplainText.nginxAnswered({ status: 400, dead: false, clientCa: true, forwardAuth: false }, lang),
      mcpExplainText.unknownHost("a.example", 1, lang), mcpExplainText.disabledHost("a.example", 1, lang), mcpExplainText.noMatch({ enabled: false, oldestAt: null, truncated: true }, lang),
      ...Object.values(mcpFindingText({ code: "exclusion_categories", categories: ["sqli"] }, lang)), ...WafCategoryKeySchema.options.flatMap((key) => Object.values(wafCategoryText(key, lang))),
    ];
    for (const text of texts) {
      if (lang === "zh-TW") expect([text, chinese.test(text), kana.test(text)]).toEqual([text, true, false]);
      else expect([text, japanese.test(text)]).toEqual([text, lang === "ja"]);
      if (lang === "ja") expect(text).not.toMatch(/undefined|null|, |。 /);
    }
  }
  expect(mcpHostPlace("proxy", "a.example", "waf_exclusions", "zh-TW")).toBe("代理主機 → a.example → WAF 排除規則");
  expect(mcpHostPlace("admin", "a.example", "waf_exclusions", "en")).toBe("Security settings → Admin access → Admin host"); expect(mcpPagePlace("decisions", "zh-TW")).toBe("封鎖黑名單 → 解除位址封鎖");
  expect([...auditActions]).toContain("mcp.call");
});

test("Japanese places use the names of the interface, and Japanese sentences join without spaces", () => {
  expect(mcpHostPlace("proxy", "a.example", "waf_threshold", "ja")).toBe("プロキシホスト → a.example → セキュリティ → ブロックのしきい値");
  expect(mcpHostPlace("proxy", "a.example", "waf_exclusions", "ja")).toBe("プロキシホスト → a.example → WAF 除外ルール");
  expect(mcpHostPlace("admin", "a.example", "waf_exclusions", "ja")).toBe("セキュリティ設定 → 管理画面 → 管理用ホスト");
  expect([mcpPagePlace("alerts", "ja"), mcpPagePlace("advisories", "ja"), mcpPagePlace("proxy_hosts", "ja", "a.example")]).toEqual(["アラート", "アップデート → セキュリティ情報", "プロキシホスト → a.example"]);
  expect(mcpExplainText.ban({ value: "192.0.2.1", type: "ban", origin: "cscli", reason: null, expiresAt: "2026-12-25T10:00:00.000Z", logged: true }, "ja"))
    .toBe("CrowdSec が送信元アドレスに基づいてこのリクエストをブロックしました。内容は検査していません。ブロックリストに登録済み：192.0.2.1（ブロック、発生元 cscli）、有効期限 2026-12-25T10:00:00.000Z。解除する前に、ブロックされた原因を確認してください。原因が残っていると、再びブロックされる可能性があります。");
  const access = (country: string | null) => mcpExplainText.access({ status: 403, rules: ["country"], country, countryBlocks: true, advanced: false }, "ja");
  expect([access("TW"), access(null)]).toEqual(["GeoIP の国別ルールが、TW からのリクエストを拒否しました。", "GeoIP の国別ルールが、不明な国からのリクエストを拒否しました。"]);
  expect(mcpFindingText({ code: "advisories_open", count: 2, components: ["nginx", "openssl"] }, "ja").message).toBe("未対応のセキュリティ情報が 2 件あります：nginx、openssl。");
});
