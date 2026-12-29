[繁體中文](../10-ai-assistant.md) | English

# 10 AI assistant (MCP)

[Contents](README.md) · [Previous: Troubleshooting](09-troubleshooting.md)

Connect your own AI tools (such as Claude Code or Codex CLI) to Menshen to find out why a page was blocked or what a host is missing, and to propose changes. **The AI cannot change settings directly**: every change takes effect only after an administrator approves it in the admin UI. The feature is off by default, and Menshen itself never connects to any AI service.

## Enable and connect

1. Sign in as an administrator, open **AI assistant** and select **Enable**.
2. Select **Create token**, choose whether the AI tool may **Look up and propose changes** or **Look up only**, and choose how long the token is valid. The token is shown only once.
3. Copy the command shown for your tool and run it. The address and the token are already filled in.

The token works only for the AI assistant and cannot call other APIs; ordinary API tokens do not work for the AI assistant either. A token stops working immediately when its creator is no longer an administrator, when the creator's account is disabled, or when the token is revoked.

Port 81 is not encrypted, so the token would be sent in clear text. Set up the [admin host](04-security.md) first and connect through its HTTPS address. The AI tool must be able to reach the admin UI directly; AI services that run only in the cloud cannot be used.

## What you can ask

- "Why does the checkout page of shop.example return 403?"
- "Check what shop.example is missing."
- "What does rule 942100 check? Which hosts exclude it?"
- "Which requests were blocked in the last hour?"
- "Point shop.example to 10.0.0.5:3000 and request a certificate."

Menshen determines why a request was blocked by comparing the access log, the alerts and the blocklist. It distinguishes between WAF rules, IP bans, request rate limits, request bodies that are too large, access rules, and responses from the website application itself. For a WAF false positive, it suggests the narrowest exclusion first. The access log is written with a delay of about 5 seconds, so wait a moment before you ask about a request that has just happened.

## Approve changes

After the AI has proposed changes, it gives you a link. You can also open the proposal from the **AI assistant** page; the number in the menu shows how many proposals are waiting for approval.

1. Read **Needs attention** first: items such as deleted settings, a WAF that stops blocking, or loosened access rules are listed at the top.
2. Check the **Changes**. Menshen works out the values before and after the change from the actual settings.
3. The **Explanation by the AI** is written by the AI and is not verified. Do not decide on the basis of the explanation alone.
4. Select **Apply all** or **Reject**.

A proposal contains at most 20 changes, and you can only apply or reject all of them together. Proposals expire after 24 hours. If the settings involved change before you approve, the proposal becomes invalid and is not applied; ask the AI to propose it again. If a proposal requests certificates, this is done first and can take several minutes; if a certificate is not issued, no host is changed.

The AI can propose to:

- Add, change, disable and delete hosts and streams
- Change WAF exclusions, the strictness, and what happens when the WAF fails
- Lift IP bans
- Request certificates (for DNS validation, the credentials must be stored beforehand)
- Change the retention settings of the access log and the automatic updates

The AI cannot change users, tokens, passwords, keys, DNS credentials, the content of access lists, advanced nginx configuration, the admin host, backups or notifications.

## Which data is sent

The AI tool sends the results of its queries to the AI service you use. They contain domains, host settings, visitor IP addresses, request paths and user agents. The values of URL parameters are always masked and only the parameter names are kept. Passwords, keys, tokens, DNS credentials and the content of advanced nginx configuration are never sent.

URLs and user agents in the access log are supplied by visitors and may contain text meant to mislead the AI. Before you approve a proposal, check the changes and the affected hosts.

Every query, proposal, approval and rejection is recorded in the **Audit log**. Applied changes are recorded under the name of the person who approved them.
