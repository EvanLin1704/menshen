import type { WafCategoryKey } from "../security";
import { choose, say } from "./language";
import type { Texts } from "./language";
import type { Language } from "./languages";
/* eslint-disable security/detect-object-injection -- Catalog keys are closed TypeScript unions. */

export type McpHostKind = "proxy" | "redirection" | "dead" | "stream" | "admin";
const kinds = {
  proxy: ["代理主機", "Proxy hosts", "プロキシホスト"], redirection: ["轉址主機", "Redirection hosts", "リダイレクトホスト"], dead: ["404 主機", "404 hosts", "404 ホスト"],
  stream: ["串流轉發", "Streams", "ストリーム"], admin: ["安全設定 → 管理介面 → 管理主機", "Security settings → Admin access → Admin host", "セキュリティ設定 → 管理画面 → 管理用ホスト"],
} as const satisfies Record<McpHostKind, Texts>;
const hostFields = {
  enabled: ["已啟用", "Enabled", "有効"], upstream: ["詳細資料 → 轉送主機", "Details → Forward host", "基本設定 → 転送先ホスト"],
  access_list: ["詳細資料 → 存取清單", "Details → Access list", "基本設定 → アクセスリスト"], certificate: ["TLS → 憑證", "TLS → Certificate", "TLS → 証明書"],
  force_ssl: ["TLS → 強制使用 SSL", "TLS → Force SSL", "TLS → SSL を強制"], hsts: ["TLS → HSTS", "TLS → HSTS", "TLS → HSTS"],
  waf_mode: ["安全 → WAF 模式", "Security → WAF mode", "セキュリティ → WAF モード"], waf_threshold: ["安全 → 阻擋門檻", "Security → Blocking threshold", "セキュリティ → ブロックのしきい値"],
  waf_categories: ["安全 → 要檢查的攻擊類別", "Security → Attack categories checked", "セキュリティ → 検査する攻撃カテゴリー"],
  rate_limit: ["安全 → 速率限制預設組合", "Security → Rate-limit preset", "セキュリティ → レート制限プリセット"], country: ["安全 → GeoIP 模式", "Security → GeoIP mode", "セキュリティ → GeoIP モード"],
  forward_auth: ["安全 → 轉送驗證網址", "Security → Forward-auth URL", "セキュリティ → フォワード認証 URL"], client_ca: ["安全 → 用戶端 CA", "Security → Client CA", "セキュリティ → クライアント CA"],
  waf_exclusions: ["WAF 排除規則", "WAF exclusions", "WAF 除外ルール"], server_config: ["進階 → 伺服器設定", "Advanced → Server config", "詳細設定 → サーバー設定"],
} as const satisfies Record<string, Texts>;
const pages = {
  proxy_hosts: ["代理主機", "Proxy hosts", "プロキシホスト"], access_lists: ["存取清單", "Access lists", "アクセスリスト"], certificates: ["憑證", "Certificates", "証明書"],
  decisions: ["封鎖黑名單 → 解除位址封鎖", "Blocklist → Unban address", "ブロックリスト → アドレスのブロックを解除"], alerts: ["告警", "Alerts", "アラート"],
  hub: ["安全設定 → CrowdSec → 規則庫", "Security settings → CrowdSec → Hub", "セキュリティ設定 → CrowdSec → Hub"], admin_host: ["安全設定 → 管理介面 → 管理主機", "Security settings → Admin access → Admin host", "セキュリティ設定 → 管理画面 → 管理用ホスト"],
  log_settings: ["連線紀錄 → 紀錄設定", "Access log → Log settings", "アクセスログ → ログ設定"], channels: ["通知 → 通知管道", "Notifications → Channels", "通知 → 通知チャネル"],
  advisories: ["更新 → 安全公告", "Updates → Advisories", "アップデート → セキュリティ情報"], update_policy: ["更新 → 原則 → 自動資料更新", "Updates → Policy → Automatic data updates", "アップデート → ポリシー → データの自動アップデート"],
} as const satisfies Record<string, Texts>;
export type McpHostField = keyof typeof hostFields;
export type McpPage = keyof typeof pages;
export const mcpHostPlace = (kind: McpHostKind, name: string, field: McpHostField, lang: Language): string =>
  kind === "admin" ? choose(kinds.admin, lang) : `${choose(kinds[kind], lang)} → ${name} → ${choose(hostFields[field], lang)}`;
export const mcpPagePlace = (page: McpPage, lang: Language, name?: string): string => choose(pages[page], lang) + (name === undefined ? "" : ` → ${name}`);

const categories = {
  method: [["請求方法限制", "Request method limits", "リクエストメソッドの制限"], ["只允許常見 HTTP 方法，擋下異常方法。", "Allows only common HTTP methods and blocks unusual ones.", "一般的な HTTP メソッドだけを許可し、通常使われないメソッドをブロックします。"]],
  scanner: [["掃描器偵測", "Scanner detection", "スキャナーの検知"], ["認出 Nikto、sqlmap 等弱點掃描工具。", "Recognises vulnerability scanners such as Nikto and sqlmap.", "Nikto や sqlmap などの脆弱性スキャナーを検知します。"]],
  protocol: [["協定規範檢查", "Protocol checks", "プロトコルの検査"], ["標頭缺漏、長度或編碼異常、不允許的副檔名。", "Missing headers, odd lengths or encodings, and forbidden file extensions.", "ヘッダーの欠落、不自然な長さやエンコーディング、禁止されたファイル拡張子を検知します。"]],
  "protocol-attack": [["協定攻擊", "Protocol attacks", "プロトコル攻撃"], ["HTTP 請求走私、回應分割、標頭注入。", "HTTP request smuggling, response splitting and header injection.", "HTTP リクエストスマグリング、HTTP レスポンス分割、HTTP ヘッダーインジェクションによる攻撃です。"]],
  multipart: [["上傳格式攻擊", "Upload format attacks", "アップロード形式の悪用"], ["利用檔案上傳（multipart）格式繞過檢查。", "Abusing the file upload (multipart) format to slip past the checks.", "ファイルアップロード（multipart）の形式を悪用し、検査をすり抜ける攻撃です。"]],
  lfi: [["本機檔案讀取", "Local file reading", "ローカルファイルインクルージョン"], ["用 ../ 路徑穿越讀取伺服器檔案（如 /etc/passwd）。", "Path traversal with ../ to read server files such as /etc/passwd.", "../ を使ったディレクトリトラバーサルにより、/etc/passwd などのサーバー上のファイルを読み取る攻撃です。"]],
  rfi: [["遠端檔案引入", "Remote file inclusion", "リモートファイルインクルージョン"], ["讓網站載入外部的惡意程式。", "Making the website load malicious code from elsewhere.", "外部にある悪意のあるコードを Web サイトに読み込ませる攻撃です。"]],
  rce: [["遠端命令執行", "Remote command execution", "リモートコマンド実行"], ["參數夾帶系統指令、Shellshock。", "System commands smuggled into parameters, Shellshock.", "パラメーターに OS コマンドを紛れ込ませる攻撃（OS コマンドインジェクション）や、Shellshock を悪用する攻撃です。"]],
  php: [["PHP 注入", "PHP injection", "PHP インジェクション"], ["PHP 程式碼與危險函式注入。", "Injected PHP code and dangerous PHP functions.", "PHP コードを注入したり、危険な PHP 関数を呼び出したりする攻撃です。"]],
  generic: [["通用程式注入", "Generic code injection", "コードインジェクション全般"], ["Node.js、Ruby、Perl 程式碼注入、SSRF 等。", "Node.js, Ruby and Perl code injection, SSRF and similar.", "Node.js、Ruby、Perl のコードインジェクションや、SSRF などの攻撃です。"]],
  xss: [["跨站腳本（XSS）", "Cross-site scripting (XSS)", "クロスサイトスクリプティング（XSS）"], ["在網頁植入惡意 JavaScript。", "Planting malicious JavaScript in web pages.", "悪意のある JavaScript を Web ページに埋め込む攻撃です。"]],
  sqli: [["SQL 注入", "SQL injection", "SQL インジェクション"], ["竄改資料庫查詢以竊取或破壞資料。", "Tampering with database queries to steal or destroy data.", "データベースへの問い合わせを改ざんし、データを盗んだり破壊したりする攻撃です。"]],
  fixation: [["工作階段固定", "Session fixation", "セッション固定攻撃"], ["強迫訪客使用攻擊者指定的登入工作階段。", "Forcing visitors onto a login session chosen by the attacker.", "攻撃者が用意したセッションで、訪問者にログインさせる攻撃です。"]],
  java: [["Java 攻擊", "Java attacks", "Java への攻撃"], ["Java 反序列化、Log4Shell 等。", "Java deserialization, Log4Shell and similar.", "Java の安全でないデシリアライゼーションや、Log4Shell などの攻撃です。"]],
} as const satisfies Record<WafCategoryKey, readonly [Texts, Texts]>;
export const wafCategoryText = (key: WafCategoryKey, lang: Language): { name: string; summary: string } =>
  ({ name: choose(categories[key][0], lang), summary: choose(categories[key][1], lang) });

const list = (items: readonly string[], lang: Language): string => items.join(lang === "en" ? ", " : "、");
const joined = (parts: readonly (string | false)[], lang: Language): string => parts.filter((part) => part !== false).join(lang === "en" ? " " : "");
const accessRules = {
  access_list: ["存取清單", "access list", "アクセスリスト"], country: ["GeoIP 國家規則", "GeoIP country rule", "GeoIP の国別ルール"], forward_auth: ["轉送驗證", "forward auth", "フォワード認証"],
  admin_allow_list: ["管理主機的允許 IP／CIDR", "allowed IPs / CIDRs of the admin host", "管理用ホストで許可する IP アドレス / CIDR"],
} as const satisfies Record<string, Texts>;
export const mcpProposalNote = (id: number, lang: Language): string => say(lang, `AI 助理提案 #${id}`, `AI assistant proposal #${id}`, `AI アシスタントの提案 #${id}`);
export type McpAccessRule = keyof typeof accessRules;
const presets = { off: ["關閉", "Off", "オフ"], relaxed: ["寬鬆", "Relaxed", "緩やか"], standard: ["標準", "Standard", "標準"], strict: ["嚴格", "Strict", "厳格"] } as const satisfies Record<string, Texts>;

export const mcpExplainText = {
  waf: (data: { rules: string[]; targets: string[]; captcha: boolean; fromAlert: boolean; crsRemedy: boolean; elsewhere: string[]; named: string[]; severalTargets: boolean; noExclusions: boolean }, lang: Language): string => joined([
    data.captcha ? say(lang, "WAF 攔下此請求並要求完成驗證碼。", "The WAF held this request and asked for a captcha.", "WAF がこのリクエストを保留し、CAPTCHA による確認を求めました。") : say(lang, "WAF 擋下此請求。", "The WAF blocked this request.", "WAF がこのリクエストをブロックしました。"),
    data.fromAlert && say(lang, "此結果只依告警判定，連線紀錄中沒有對應的請求。", "This comes from the alert alone; the access log has no matching request.", "この結果はアラートだけに基づくもので、アクセスログに該当するリクエストはありません。"),
    data.rules.length ? say(lang, `命中規則：${list(data.rules, lang)}。`, `Matched rules: ${list(data.rules, lang)}.`, `一致したルール：${list(data.rules, lang)}。`) :
      say(lang, "告警沒有列出命中的攻擊規則。", "The alert does not name an attack rule.", "アラートには、一致した攻撃ルールの記載がありません。"),
    data.targets.length > 0 && say(lang, `觸發的參數：${list(data.targets, lang)}。`, `Triggering parameter: ${list(data.targets, lang)}.`, `検知されたパラメーター：${list(data.targets, lang)}。`),
    say(lang, "確認這是正常請求後，再考慮排除。", "Consider an exclusion only after confirming the request is legitimate.", "正常なリクエストであることを確認してから、除外を検討してください。"),
    data.crsRemedy && say(lang, "排除參數只影響 OWASP CRS 規則，不影響 CVE 虛擬修補。", "Excluding a parameter affects OWASP CRS rules only, not CVE virtual patches.", "パラメーターの除外は OWASP CRS ルールだけに適用され、CVE の仮想パッチには影響しません。"),
    data.severalTargets && say(lang, "觸發的參數不只一個，須全部排除才會放行。", "Several parameters triggered; all of them have to be excluded.", "複数のパラメーターが検知されたため、そのすべてを除外する必要があります。"),
    data.elsewhere.length > 0 && say(lang, `規則 ${list(data.elsewhere, lang)} 比對的不只是參數，只排除參數後仍可能被擋。`,
      `Rules ${list(data.elsewhere, lang)} matched more than a parameter, so excluding parameters alone may not be enough.`, `ルール ${list(data.elsewhere, lang)} はパラメーター以外の部分にも一致しているため、パラメーターを除外するだけではブロックが解消しない可能性があります。`),
    data.named.length > 0 && say(lang, `規則 ${list(data.named, lang)} 不屬於 OWASP CRS，須以規則名稱排除。`, `Rules ${list(data.named, lang)} are not part of OWASP CRS and are excluded by rule name.`, `ルール ${list(data.named, lang)} は OWASP CRS に含まれないため、ルール名で除外します。`),
    data.noExclusions && say(lang, "WAF 排除規則只能設定在代理主機。", "WAF exclusions exist for proxy hosts only.", "WAF 除外ルールを設定できるのはプロキシホストだけです。"),
  ], lang),
  ban: (data: { value: string; type: "ban" | "captcha"; origin: string; reason: string | null; expiresAt: string; logged: boolean }, lang: Language): string => joined([
    data.logged ? say(lang, "CrowdSec 依來源位址攔下此請求，沒有檢查請求內容。", "CrowdSec stopped this request because of its source address, without inspecting its content.", "CrowdSec が送信元アドレスに基づいてこのリクエストをブロックしました。内容は検査していません。") :
      say(lang, "連線紀錄中沒有符合的請求，但此位址目前在封鎖黑名單中，連線會被攔下。", "The access log has no matching request, but this address is on the blocklist and would be stopped.", "アクセスログに該当するリクエストはありませんが、このアドレスはブロックリストに登録されているため、接続はブロックされます。"),
    say(lang, `有效的決策：${data.value}（${data.type === "ban" ? "封鎖" : "驗證碼"}，來源 ${data.origin}${data.reason === null ? "" : `，原因 ${data.reason}`}），到期時間 ${data.expiresAt}。`,
      `On the blocklist: ${data.value} (${data.type === "ban" ? "ban" : "captcha"}, origin ${data.origin}${data.reason === null ? "" : `, reason ${data.reason}`}), expires ${data.expiresAt}.`,
      `ブロックリストに登録済み：${data.value}（${data.type === "ban" ? "ブロック" : "CAPTCHA"}、発生元 ${data.origin}${data.reason === null ? "" : `、理由 ${data.reason}`}）、有効期限 ${data.expiresAt}。`),
    say(lang, "解除前請先查明被封鎖的原因，否則可能再次被封鎖。", "Find out why the address was banned before lifting it, or it may be banned again.", "解除する前に、ブロックされた原因を確認してください。原因が残っていると、再びブロックされる可能性があります。"),
  ], lang),
  stoppedUnknown: (data: { alertsUnavailable: boolean; alertsTruncated: boolean; decisionsUnavailable: boolean; laterDecision: boolean; anonymised: boolean; community: boolean; failClosed: boolean }, lang: Language): string => joined([
    say(lang, "CrowdSec 攔下此請求，但找不到對應的告警，也無法確認來源當時在封鎖黑名單中，原因不明。", "CrowdSec stopped this request, but there is no matching alert and no ban known to have been active then, so the cause is unknown.", "CrowdSec がこのリクエストをブロックしましたが、該当するアラートも、その時点で有効だったと確認できるブロックもないため、原因は不明です。"),
    data.alertsUnavailable && say(lang, "目前讀不到告警。", "Alerts cannot be read at the moment.", "現在、アラートを読み取れません。"),
    data.decisionsUnavailable && say(lang, "目前讀不到封鎖黑名單。", "The blocklist cannot be read at the moment.", "現在、ブロックリストを読み取れません。"),
    data.alertsTruncated && say(lang, "告警數量過多，只讀到較新的部分。", "There are too many alerts; only the newest were read.", "アラートが多すぎるため、新しいものだけを読み取りました。"),
    data.laterDecision && say(lang, "此位址目前在封鎖黑名單中，但無法確認此請求當時已經生效。", "The address is on the blocklist, but the ban is not known to have been in effect at the time of this request.", "このアドレスは現在ブロックリストに登録されていますが、このリクエストの時点で有効だったかどうかは確認できません。"),
    data.anonymised && say(lang, "連線紀錄的 IP 已匿名化，無法比對封鎖黑名單。", "Client addresses in the log are anonymised, so they cannot be matched with the blocklist.", "アクセスログの IP アドレスは匿名化されているため、ブロックリストと照合できません。"),
    data.community && say(lang, "可能來自 CrowdSec 社群封鎖清單，其中的位址不會列在此處。", "The CrowdSec community blocklist may be the cause; its addresses are not listed here.", "CrowdSec のコミュニティブロックリストが原因の可能性があります。そのアドレスはここには表示されません。"),
    data.failClosed && say(lang, "WAF 無法回應時設定為拒絕請求，也可能是這個原因。", "Requests are refused while the WAF cannot answer, which may also be the cause.", "WAF が応答できない間はリクエストを拒否する設定のため、それが原因の可能性もあります。"),
    say(lang, "封鎖也可能已到期或已解除。", "A ban may also have expired or been lifted.", "ブロックがすでに期限切れになったか、解除された可能性もあります。"),
  ], lang),
  checkInterrupted: (status: number, lang: Language): string => status === 499 ?
    say(lang, "CrowdSec 檢查期間，訪客就中斷了連線。", "The visitor closed the connection while CrowdSec was checking the request.", "CrowdSec がリクエストを検査している間に、訪問者が接続を切断しました。") :
    say(lang, "CrowdSec 檢查期間發生錯誤，請求沒有送到網站。", "An error occurred during the CrowdSec check and the request did not reach the website.", "CrowdSec の検査中にエラーが発生し、リクエストは Web サイトに届きませんでした。"),
  rateLimit: (preset: keyof typeof presets | null, lang: Language): string => preset === null || preset === "off" ?
    say(lang, "nginx 因請求過於頻繁而回應 429，但此主機目前未啟用速率限制，可能是設定已變更，或來自進階設定。", "nginx answered 429 for too many requests, but this host has no rate limit now; the setting may have changed since, or the server config sets one.", "リクエストが多すぎるため nginx が 429 を返しましたが、このホストでは現在、レート制限が無効です。その後に設定が変更されたか、サーバー設定で制限されている可能性があります。") :
    say(lang, `請求過於頻繁或同時連線過多，超過速率限制（目前為「${choose(presets[preset], lang)}」）。`, `Too many requests or simultaneous connections: the rate limit was exceeded (now "${choose(presets[preset], lang)}").`, `リクエストまたは同時接続が多すぎるため、レート制限（現在は「${choose(presets[preset], lang)}」）を超えました。`),
  bodyTooLarge: (lang: Language): string => say(lang, "請求本文超過 nginx 的上限（預設 1 MB），請求沒有送到網站。可在伺服器設定以 client_max_body_size 提高。",
    "The request body exceeds the nginx limit (1 MB by default) and never reached the website. Raise it with client_max_body_size in the server config.", "リクエストボディが nginx の上限（デフォルトは 1 MB）を超えたため、Web サイトに届きませんでした。上限はサーバー設定の client_max_body_size で引き上げられます。"),
  access: (data: { status: number; rules: McpAccessRule[]; country: string | null; countryBlocks: boolean; advanced: boolean }, lang: Language): string => {
    const names = data.rules.map((rule) => choose(accessRules[rule], lang));
    return joined([
      data.countryBlocks ? say(lang, `GeoIP 國家規則擋下來自 ${data.country ?? "未知國家"} 的請求。`, `The GeoIP country rule refused a request from ${data.country ?? "an unknown country"}.`, `GeoIP の国別ルールが、${data.country === null ? "不明な国" : `${data.country} `}からのリクエストを拒否しました。`) :
        say(lang, `nginx 自行回應 ${data.status}，請求沒有送到網站，也不是 WAF 或封鎖黑名單造成。`, `nginx answered ${data.status} itself; the request did not reach the website, and neither the WAF nor a ban stopped it.`, `nginx 自体が ${data.status} を返しました。リクエストは Web サイトに届いておらず、WAF やブロックリストによるものでもありません。`),
      !data.countryBlocks && names.length > 0 && say(lang, `此主機目前啟用、會造成此狀態的規則：${list(names, lang)}。`, `Rules active on this host that can cause it: ${list(names, lang)}.`, `このホストで現在有効なルールのうち、原因となり得るもの：${list(names, lang)}。`),
      !data.countryBlocks && names.length === 0 && say(lang, "此主機目前沒有會造成此狀態的存取規則，可能是設定已變更。", "No access rule that causes this is active on the host now; the setting may have changed since.", "原因となるアクセスルールは、現在このホストでは有効になっていません。その後に設定が変更された可能性があります。"),
      !data.countryBlocks && data.advanced && say(lang, "進階設定也可能造成此狀態。", "The server config may also cause it.", "サーバー設定が原因の可能性もあります。"),
    ], lang);
  },
  upstreamAnswered: (status: number, lang: Language): string => say(lang, `網站程式自己回應 ${status}，不是 Menshen 擋下。請檢查網站程式的權限、路由或紀錄。`,
    `The website itself answered ${status}; Menshen did not block it. Check the application's permissions, routes or logs.`, `Web サイト自体が ${status} を返しました。Menshen によるブロックではありません。アプリケーションの権限、ルーティング、ログを確認してください。`),
  upstreamDown: (status: number, lang: Language): string => status === 504 ?
    say(lang, "網站沒有在時限內回應（504）。請檢查上游服務的負載與網路。", "The website did not answer in time (504). Check the upstream service and the network.", "Web サイトが制限時間内に応答しませんでした（504）。アップストリームサービスの負荷とネットワークを確認してください。") :
    say(lang, `nginx 沒有取得網站的有效回應（${status}）。請檢查上游服務是否執行中，以及轉送主機、連接埠與通訊協定是否正確。`,
      `nginx got no valid answer from the website (${status}). Check that the upstream service runs and that forward host, port and scheme are right.`, `nginx が Web サイトから有効な応答を得られませんでした（${status}）。アップストリームサービスが動作していることと、転送先ホスト、転送先ポート、転送プロトコルが正しいことを確認してください。`),
  nginxAnswered: (data: { status: number; dead: boolean; clientCa: boolean; forwardAuth: boolean }, lang: Language): string => joined([
    data.dead && data.status === 404 ? say(lang, "404 主機對所有請求回應 404，這是設定的行為。", "A 404 host answers every request with 404; this is what it is configured to do.", "404 ホストはすべてのリクエストに 404 を返します。これは設定どおりの動作です。") :
      data.status === 499 ? say(lang, "訪客在收到回應前就中斷了連線。", "The visitor closed the connection before the answer.", "応答を受け取る前に、訪問者が接続を切断しました。") :
        say(lang, `nginx 自行回應 ${data.status}，不是 WAF、封鎖黑名單或網站程式造成。`, `nginx answered ${data.status} itself; neither the WAF, a ban nor the website caused it.`, `nginx 自体が ${data.status} を返しました。WAF、ブロックリスト、Web サイトによるものではありません。`),
    data.clientCa && data.status === 400 && say(lang, "此主機要求用戶端憑證，可能是憑證未提供或無效。", "The host requires a client certificate; it may be missing or invalid.", "このホストにはクライアント証明書が必要です。証明書が提示されていないか、無効である可能性があります。"),
    data.forwardAuth && data.status === 500 && say(lang, "此主機使用轉送驗證，可能是驗證服務沒有回應或回應異常。", "The host uses forward auth; the authentication service may be down or answering unexpectedly.", "このホストはフォワード認証を使用しています。認証サービスが停止しているか、想定外の応答を返している可能性があります。"),
  ], lang),
  unknownHost: (name: string, requests: number, lang: Language): string => say(lang,
    `沒有主機使用網域 ${name}，請求由預設網站處理。期間內的請求數：${requests}。`, `No host uses the domain ${name}; the default site answers. Requests in the period: ${requests}.`, `ドメイン ${name} を使用するホストはなく、デフォルトサイトが応答します。期間中のリクエスト数：${requests}。`),
  disabledHost: (name: string, requests: number, lang: Language): string => say(lang,
    `主機 ${name} 已停用，請求由預設網站處理。期間內的請求數：${requests}。`, `Host ${name} is disabled; the default site answers. Requests in the period: ${requests}.`, `ホスト ${name} は無効になっているため、デフォルトサイトが応答します。期間中のリクエスト数：${requests}。`),
  noMatch: (data: { enabled: boolean; oldestAt: string | null; truncated: boolean }, lang: Language): string => joined([
    say(lang, "期間內沒有符合條件的錯誤或被攔下的請求。", "No failed or stopped request matches in this period.", "この期間に、条件に一致するエラーやブロックされたリクエストはありません。"),
    data.enabled && say(lang, "連線紀錄最多延遲約 5 秒寫入，剛發生的請求請稍後再查。", "The access log is written up to about 5 seconds late; ask again shortly about a request that has just happened.", "アクセスログへの書き込みは最大で約 5 秒遅れます。直前のリクエストについては、少し待ってからもう一度確認してください。"),
    !data.enabled && say(lang, "連線紀錄目前已停用，因此可能沒有紀錄。", "The access log is off, so requests may not have been recorded.", "アクセスログが無効になっているため、記録されていない可能性があります。"),
    data.oldestAt === null ? say(lang, "連線紀錄是空的。", "The access log is empty.", "アクセスログは空です。") : say(lang, `連線紀錄最早到 ${data.oldestAt}。`, `The access log goes back to ${data.oldestAt}.`, `アクセスログの最も古い記録は ${data.oldestAt} です。`),
    data.truncated && say(lang, "紀錄過大，只檢查到較新的部分，請縮短時間範圍。", "The log is too large and only its newest part was read; use a shorter period.", "ログが大きすぎるため、新しい部分だけを確認しました。期間を短くしてください。"),
  ], lang),
};

export type McpFinding =
  | { code: "certificate_missing" | "https_redirect_missing" | "waf_off" | "waf_detect_only" | "hsts_off" | "host_disabled" | "access_list_unused" |
    "notification_channel_missing" | "admin_without_https" | "access_log_off" | "rule_updates_off" | "waf_tuning_not_applied" | "certificate_failed" }
  | { code: "certificate_expiring"; days: number }
  | { code: "exclusion_path" } | { code: "exclusion_parameter"; target: string } | { code: "exclusion_categories"; categories: WafCategoryKey[] }
  | { code: "upstream_errors"; count: number } | { code: "advisories_open"; count: number; components: string[] };
export function mcpFindingText(finding: McpFinding, lang: Language): { message: string; suggestion: string } {
  const text = (message: Texts, suggestion: Texts) => ({ message: choose(message, lang), suggestion: choose(suggestion, lang) });
  switch (finding.code) {
    case "certificate_missing": return text(["此主機沒有憑證，HTTPS 連線會失敗或出現憑證警告。", "The host has no certificate, so HTTPS fails or shows a certificate warning.", "このホストには証明書がないため、HTTPS 接続が失敗するか、証明書の警告が表示されます。"],
      ["申請或選擇涵蓋此網域的憑證。", "Request or select a certificate that covers the domain.", "このドメインをカバーする証明書を申請または選択してください。"]);
    case "https_redirect_missing": return text(["此主機有憑證，但未將 HTTP 轉為 HTTPS，仍可使用未加密連線。", "The host has a certificate but does not redirect HTTP to HTTPS, so unencrypted connections still work.", "このホストには証明書がありますが、HTTP を HTTPS にリダイレクトしていないため、暗号化されていない接続も可能です。"],
      ["開啟強制使用 SSL。", "Turn on Force SSL.", "「SSL を強制」をオンにしてください。"]);
    case "certificate_expiring": return finding.days < 0 ? text(["憑證已到期。", "The certificate has expired.", "証明書の有効期限が切れています。"], ["續期或更換憑證。", "Renew or replace the certificate.", "証明書を更新するか、別の証明書に交換してください。"]) :
      text([`憑證將在 ${finding.days} 天後到期。`, `The certificate expires in ${finding.days} days.`, `証明書の有効期限はあと ${finding.days} 日です。`],
        ["續期或更換憑證，並查看自動續期為何沒有執行。", "Renew or replace the certificate and check why it was not renewed automatically.", "証明書を更新または交換し、自動更新が実行されなかった原因を確認してください。"]);
    case "certificate_failed": return text(["憑證簽發或續期失敗。", "Issuing or renewing the certificate failed.", "証明書の発行または更新に失敗しました。"],
      ["在憑證頁面查看錯誤，修正後重新續期。", "Read the error on the Certificates page, fix it and renew.", "「証明書」ページでエラーを確認し、修正してから更新してください。"]);
    case "waf_off": return text(["此主機未啟用 WAF。", "The WAF is off for this host.", "このホストでは WAF が無効です。"],
      ["先將 WAF 模式設為僅偵測，確認沒有誤判後改為阻擋。", "Set the WAF mode to Detect, then to Block once there are no false positives.", "まず WAF モードを「検知のみ」に設定し、誤検知がないことを確認してから「ブロック」に変更してください。"]);
    case "waf_detect_only": return text(["WAF 只記錄攻擊，不會阻擋。", "The WAF only records attacks and does not block them.", "WAF は攻撃を記録するだけで、ブロックしません。"],
      ["確認告警沒有誤判後，將 WAF 模式改為阻擋。", "Set the WAF mode to Block once the alerts show no false positives.", "アラートに誤検知がないことを確認してから、WAF モードを「ブロック」に変更してください。"]);
    case "hsts_off": return text(["此主機強制使用 HTTPS，但未啟用 HSTS，瀏覽器仍可能先以 HTTP 連線。", "The host forces HTTPS but HSTS is off, so browsers may still start with HTTP.", "このホストは HTTPS を強制していますが、HSTS が無効のため、ブラウザーが最初に HTTP で接続する可能性があります。"],
      ["確認 HTTPS 正常後開啟 HSTS。", "Turn on HSTS once HTTPS works.", "HTTPS が正常に動作することを確認してから、HSTS をオンにしてください。"]);
    case "exclusion_path": return text(["WAF 排除規則涵蓋路徑 /，等於整台主機都不檢查。", "A WAF exclusion covers the path /, so nothing on the host is inspected.", "WAF 除外ルールがパス / を対象としているため、このホスト全体が検査されません。"],
      ["刪除此排除規則，改為只排除誤判的參數或規則。", "Delete it and exclude only the parameter or rule that causes false positives.", "この除外ルールを削除し、誤検知の原因となるパラメーターまたはルールだけを除外してください。"]);
    case "exclusion_parameter": return text([`參數 ${finding.target} 略過所有 CRS 規則。`, `The parameter ${finding.target} is exempt from all CRS rules.`, `パラメーター ${finding.target} は、すべての CRS ルールの検査対象から除外されています。`],
      ["如果只有一條規則誤判，改為只對該規則排除此參數。", "If only one rule causes false positives, exclude the parameter for that rule only.", "誤検知の原因が 1 つのルールだけの場合は、そのルールに限ってこのパラメーターを除外してください。"]);
    case "exclusion_categories": { const names = list(finding.categories.map((key) => wafCategoryText(key, lang).name), lang);
      return text([`此主機不檢查以下攻擊類別：${names}。`, `These attack categories are not checked on this host: ${names}.`, `このホストでは、次の攻撃カテゴリーを検査していません：${names}。`],
        ["重新啟用這些類別，改為只排除誤判的規則或參數。", "Turn the categories back on and exclude only the rule or parameter that causes false positives.", "これらのカテゴリーを再び有効にし、誤検知の原因となるルールまたはパラメーターだけを除外してください。"]); }
    case "upstream_errors": return text([`過去一小時有 ${finding.count} 個請求得到 502 或 504。`, `${finding.count} requests ended in 502 or 504 in the last hour.`, `過去 1 時間に ${finding.count} 件のリクエストが 502 または 504 になりました。`],
      ["檢查上游服務是否執行中，以及轉送主機與連接埠是否正確。", "Check that the upstream service runs and that forward host and port are right.", "アップストリームサービスが動作していることと、転送先ホストと転送先ポートが正しいことを確認してください。"]);
    case "host_disabled": return text(["此主機已停用，網域由預設網站回應。", "The host is disabled; the default site answers for its domains.", "このホストは無効になっており、そのドメインにはデフォルトサイトが応答します。"],
      ["需要使用時重新啟用，不再使用就刪除。", "Enable it if it is needed, or delete it.", "必要な場合は有効にし、不要な場合は削除してください。"]);
    case "access_list_unused": return text(["沒有主機使用此存取清單。", "No host uses this access list.", "このアクセスリストを使用しているホストはありません。"],
      ["套用到需要限制的主機，或刪除。", "Assign it to the hosts that need it, or delete it.", "必要なホストに割り当てるか、削除してください。"]);
    case "notification_channel_missing": return text(["沒有啟用的通知管道，憑證失敗或安全公告不會通知你。", "No notification channel is enabled, so certificate failures and advisories are not reported.", "有効な通知チャネルがないため、証明書の失敗やセキュリティ情報が通知されません。"],
      ["新增 Telegram 或電子郵件管道並測試。", "Add a Telegram or email channel and test it.", "Telegram またはメールのチャネルを追加し、テストしてください。"]);
    case "admin_without_https": return text(["管理介面沒有設定管理主機，連接埠 81 的連線不加密。", "The admin interface has no admin host; connections to port 81 are not encrypted.", "管理画面に管理用ホストが設定されていないため、ポート 81 への接続は暗号化されません。"],
      ["設定管理主機，改用 HTTPS 網址登入。", "Set up the admin host and sign in over HTTPS.", "管理用ホストを設定し、HTTPS でサインインしてください。"]);
    case "advisories_open": { const components = list(finding.components, lang);
      return text([`有 ${finding.count} 筆待處理的安全公告：${components}。`, `${finding.count} security advisories are open: ${components}.`, `未対応のセキュリティ情報が ${finding.count} 件あります：${components}。`],
        ["查看公告並更新到已修補的版本。", "Review the advisories and update to a fixed version.", "セキュリティ情報を確認し、修正済みのバージョンにアップデートしてください。"]); }
    case "access_log_off": return text(["連線紀錄已停用，無法查出請求被擋的原因。", "The access log is off, so blocked requests cannot be explained.", "アクセスログが無効のため、リクエストがブロックされた原因を調べられません。"],
      ["啟用連線紀錄。", "Turn on the access log.", "アクセスログを有効にしてください。"]);
    case "rule_updates_off": return text(["CrowdSec 規則庫沒有自動更新，新的攻擊規則與虛擬修補不會生效。", "The CrowdSec hub is not updated automatically, so new attack rules and virtual patches do not take effect.", "CrowdSec Hub が自動更新されないため、新しい攻撃ルールや仮想パッチが適用されません。"],
      ["開啟規則庫的自動更新。", "Turn on automatic hub updates.", "CrowdSec Hub の自動更新をオンにしてください。"]);
    case "waf_tuning_not_applied": return text(["找不到已安裝規則庫讀取 CRS 設定的位置，嚴格程度、門檻與參數排除沒有生效。", "The place where the installed rule set reads its CRS settings was not found, so strictness, thresholds and parameter exclusions are not in effect.",
      "インストール済みのルールセットが CRS の設定を読み込む箇所が見つからないため、検知の厳しさ、しきい値、パラメーターの除外が適用されていません。"],
      ["更新規則庫並查看 CrowdSec 紀錄；仍未解決時請回報。", "Update the hub and check the CrowdSec log; report it if it persists.", "CrowdSec Hub を更新し、CrowdSec のログを確認してください。解決しない場合は報告してください。"]);
  }
}
