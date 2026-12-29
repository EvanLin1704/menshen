import type { zhTWHealth } from './zh-TW.health';

export const jaHealth = {
  "Health check": "ヘルスチェック",
  "Check path": "チェック対象のパス",
  "Check the destination every minute and send a notification when it goes down or comes back.": "転送先を 1 分ごとに確認し、異常の発生時と復旧時に通知を送信します。",
  "Check every minute whether the TCP port accepts connections and send a notification when it goes down or comes back.": "TCP ポートに接続できるかを 1 分ごとに確認し、異常の発生時と復旧時に通知を送信します。",
  "Needs TCP. UDP cannot be checked.": "TCP が必要です。UDP は確認できません。",
  "Any response with a status below 500 counts as healthy, including a login page.": "ステータスコードが 500 未満の応答は、ログインページも含めてすべて正常とみなします。",
  "MySQL and MariaDB count each check as a failed connection and may block Menshen’s address after 100 in a row without a successful login.": "MySQL と MariaDB は確認のたびに接続の失敗として数えます。ログインが一度も成功しないまま 100 回続くと、Menshen のアドレスをブロックすることがあります。",
  "No notification channel is enabled, so nobody will be notified.": "有効な通知チャネルがないため、誰にも通知されません。",
  "Set up a notification channel": "通知チャネルを設定",
  "Down": "異常",
  "Since {time}": "{time} から",
  "Healthy since {time}": "{time} から正常",
  "A health check needs TCP": "ヘルスチェックには TCP が必要です",
  "Use a path starting with /, optionally with a query, at most 512 characters; no spaces, #, quotes or backslashes.": "/ で始まるパスを 512 文字以内で入力してください。クエリも指定できます。空白、#、引用符、バックスラッシュは使用できません。",
} as const satisfies Readonly<Record<keyof typeof zhTWHealth, string>>;
