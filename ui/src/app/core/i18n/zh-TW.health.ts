export const zhTWHealth = {
  "Health check": "健康檢查",
  "Check path": "檢查路徑",
  "Check the destination every minute and send a notification when it goes down or comes back.": "每分鐘檢查目的地，異常與恢復時都會發出通知。",
  "Check every minute whether the TCP port accepts connections and send a notification when it goes down or comes back.": "每分鐘檢查 TCP 連接埠是否能連線，異常與恢復時都會發出通知。",
  "Needs TCP. UDP cannot be checked.": "需要啟用 TCP；UDP 無法檢查。",
  "Any response with a status below 500 counts as healthy, including a login page.": "回應狀態碼低於 500 即視為正常，包含登入頁面。",
  "MySQL and MariaDB count each check as a failed connection and may block Menshen’s address after 100 in a row without a successful login.": "MySQL 與 MariaDB 會把每次檢查計為一次連線失敗；連續 100 次且期間沒有成功登入時，可能會封鎖 Menshen 的位址。",
  "No notification channel is enabled, so nobody will be notified.": "尚未啟用任何通知管道，因此不會有人收到通知。",
  "Set up a notification channel": "設定通知管道",
  "Down": "異常",
  "Since {time}": "自 {time} 起",
  "Healthy since {time}": "自 {time} 起正常",
  "A health check needs TCP": "健康檢查需要啟用 TCP",
  "Use a path starting with /, optionally with a query, at most 512 characters; no spaces, #, quotes or backslashes.": "請使用以 / 開頭的路徑，可附加查詢字串，最多 512 個字元；不得包含空白、#、引號或反斜線。"
} as const satisfies Readonly<Record<string, string>>;
