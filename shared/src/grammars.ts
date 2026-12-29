import { z } from "zod";

export const grammarMessages = {
  DomainName: "Use a lowercase ASCII punycode hostname with RFC 1123 labels, at most 253 characters, no trailing dot, and at most one leading *. before at least two labels.",
  DomainNames: "Provide 1–100 unique domain names.",
  Hostname: "Use a lowercase ASCII punycode RFC 1123 hostname without a wildcard or trailing dot, at most 253 characters.",
  IpAddress: "Use an IPv4 or bracket-less IPv6 address without a zone identifier.",
  Port: "Use an integer port from 1 to 65535.",
  ForwardHost: "Use a hostname, IPv4, or bracket-less IPv6 address, without a scheme, port, path, whitespace, quotes, or nginx syntax.",
  LocationPath: "Use a prefix path starting with /, at most 512 characters; no modifiers, whitespace, semicolons, braces, #, quotes, $, or backslashes.",
  Cidr: "Use an IPv4 or bracket-less IPv6 address, optionally followed by a prefix from 0–32 or 0–128 respectively.",
  HttpUrl: "Use an absolute http:// or https:// URL with a lowercase punycode hostname or IP, optional port and path/query, at most 2048 characters; no credentials, fragment, whitespace, backslash, or control characters.",
  Email: "Use an ASCII email addr-spec with a dot-atom local part of at most 64 characters and a hostname, at most 254 characters overall.",
  AdvancedConfig: "Use valid UTF-8 text of at most 65536 bytes without NUL; advanced config requires admin permission, audit, and nginx -t validation.",
  Name: "Use 1–100 printable characters after trimming surrounding whitespace.",
  Username: "Use 1–64 ASCII letters, digits, periods, underscores, @, or hyphens; no colon.",
  Password: "Use 10–128 characters; there are no composition rules.",
  TotpCode: "Use exactly six ASCII digits.",
  RecoveryCode: "Use eight uppercase base32 characters in the form XXXX-XXXX (A–Z and 2–7).",
  punycode: "Raw Unicode domains are not accepted; send the ASCII punycode form (the UI can convert it with the URL API).",
} as const;

const ascii = /^[\x00-\x7f]*$/;
const ipv4 = z.ipv4();
const ipv6 = z.ipv6();

function text(rule: string, minimum: number, maximum: number) {
  return z.string({ error: rule }).min(minimum, rule).max(maximum, rule);
}

function isIpv6(value: string): boolean {
  if (/[^0-9a-fA-F:.]/.test(value)) return false;
  if (!value.includes(".")) return ipv6.safeParse(value).success;
  const colon = value.lastIndexOf(":");
  const tail = value.slice(colon + 1);
  return ipv4.safeParse(tail).success &&
    ipv6.safeParse(`${value.slice(0, colon + 1)}0:0`).success;
}

function isIp(value: string): boolean {
  return !/[^0-9a-fA-F:.]/.test(value) && (ipv4.safeParse(value).success || isIpv6(value));
}

function isHostname(value: string): boolean {
  return value.length > 0 && value.length <= 253 && !/[^a-z0-9.-]/.test(value) &&
    value.split(".").every((part) => part.length > 0 && part.length <= 63 && !part.startsWith("-") && !part.endsWith("-"));
}

function domainGrammar(wildcard: boolean) {
  const rule = wildcard ? grammarMessages.DomainName : grammarMessages.Hostname;
  return text(rule, 1, 253).superRefine((value, context) => {
    if (!ascii.test(value)) {
      context.addIssue({ code: "custom", message: grammarMessages.punycode });
      return;
    }
    const suffix = wildcard && value.startsWith("*.") ? value.slice(2) : value;
    if (!isHostname(suffix) || (suffix !== value && suffix.split(".").length < 2)) {
      context.addIssue({ code: "custom", message: rule });
    }
  });
}

export const DomainName = domainGrammar(true).describe(grammarMessages.DomainName);
export const Hostname = domainGrammar(false).describe(grammarMessages.Hostname);
export const DomainNames = z.array(DomainName, { error: grammarMessages.DomainNames })
  .min(1, grammarMessages.DomainNames).max(100, grammarMessages.DomainNames)
  .refine((names) => new Set(names).size === names.length, grammarMessages.DomainNames)
  .describe(grammarMessages.DomainNames);
export const IpAddress = text(grammarMessages.IpAddress, 2, 45).refine(isIp, grammarMessages.IpAddress)
  .describe(grammarMessages.IpAddress);
export const Port = z.number({ error: grammarMessages.Port }).int(grammarMessages.Port)
  .min(1, grammarMessages.Port).max(65535, grammarMessages.Port).describe(grammarMessages.Port);

function isForwardHost(value: string): boolean {
  return isIp(value) || (!/^[0-9.]+$/.test(value) && isHostname(value));
}

export const ForwardHost = text(grammarMessages.ForwardHost, 1, 253).superRefine((value, context) => {
  if (!ascii.test(value)) context.addIssue({ code: "custom", message: grammarMessages.punycode });
  else if (!isForwardHost(value)) context.addIssue({ code: "custom", message: grammarMessages.ForwardHost });
}).describe(grammarMessages.ForwardHost);

export const LocationPath = text(grammarMessages.LocationPath, 1, 512)
  .regex(/^\/[A-Za-z0-9._~!&()*+,=:@%/-]*(?![\s\S])/, grammarMessages.LocationPath)
  .describe(grammarMessages.LocationPath);

export const Cidr = text(grammarMessages.Cidr, 2, 49).refine((value) => {
  const [address, prefix, extra] = value.split("/");
  if (!address || extra !== undefined || !isIp(address)) return false;
  return prefix === undefined || (/^(?:0|[1-9][0-9]{0,2})(?![\s\S])/.test(prefix) &&
    Number(prefix) <= (ipv4.safeParse(address).success ? 32 : 128));
}, grammarMessages.Cidr).describe(grammarMessages.Cidr);

export const HttpUrl = text(grammarMessages.HttpUrl, 1, 2048).superRefine((value, context) => {
  const schemeEnd = value.indexOf("://");
  const scheme = value.slice(0, schemeEnd);
  const authority = schemeEnd > 0 ? value.slice(schemeEnd + 3).split(/[/?#]/)[0] : undefined;
  if (authority && !ascii.test(authority)) {
    context.addIssue({ code: "custom", message: grammarMessages.punycode });
    return;
  }
  let valid = false;
  if (authority && (scheme === "http" || scheme === "https") && !/[\s\p{Cc}\\#]/u.test(value)) {
    const bracketed = authority.startsWith("[");
    const close = authority.indexOf("]");
    const parts = authority.split(":");
    const host = bracketed ? authority.slice(1, close) : parts[0];
    const suffix = bracketed ? authority.slice(close + 1) : "";
    const port = bracketed ? (suffix.startsWith(":") ? suffix.slice(1) : undefined) : parts[1];
    const validAuthority = bracketed ? close > 0 && (suffix === "" || suffix.startsWith(":")) : parts.length <= 2;
    valid = validAuthority && host !== undefined && (bracketed ? isIpv6(host) : isForwardHost(host)) &&
      (port === undefined || (port.length > 0 && !/[^0-9]/.test(port) && Port.safeParse(Number(port)).success));
    if (valid) {
      try {
        const parsed = new URL(value);
        if (!bracketed && parsed.hostname !== host) valid = false;
      } catch { valid = false; }
    }
  }
  if (!valid) context.addIssue({ code: "custom", message: grammarMessages.HttpUrl });
}).describe(grammarMessages.HttpUrl);

export const Email = text(grammarMessages.Email, 3, 254).superRefine((value, context) => {
  const [local, domain, extra] = value.split("@");
  if (domain !== undefined && !ascii.test(domain)) {
    context.addIssue({ code: "custom", message: grammarMessages.punycode });
    return;
  }
  const valid = extra === undefined && local !== undefined && domain !== undefined && local.length <= 64 &&
    local.split(".").every((part) => part.length > 0 && !/[^A-Za-z0-9!#$%&'*+/=?^_`{|}~-]/.test(part)) &&
    isHostname(domain.toLowerCase());
  if (!valid) context.addIssue({ code: "custom", message: grammarMessages.Email });
}).describe(grammarMessages.Email);

const encoder = new TextEncoder();
export const AdvancedConfig = text(grammarMessages.AdvancedConfig, 0, 65536).refine((value) => {
  if (value.includes("\0") || encoder.encode(value).length > 65536) return false;
  for (const character of value) {
    const point = character.codePointAt(0) ?? 0;
    if (point >= 0xd800 && point <= 0xdfff) return false;
  }
  return true;
}, grammarMessages.AdvancedConfig).describe(grammarMessages.AdvancedConfig);
export const Name = z.string({ error: grammarMessages.Name }).trim().min(1, grammarMessages.Name).max(100, grammarMessages.Name)
  .refine((value) => !/\p{C}/u.test(value), grammarMessages.Name).describe(grammarMessages.Name);
export const Username = text(grammarMessages.Username, 1, 64).regex(/^[A-Za-z0-9._@-]+(?![\s\S])/, grammarMessages.Username)
  .describe(grammarMessages.Username);
export const Password = text(grammarMessages.Password, 10, 128).describe(grammarMessages.Password);
export const TotpCode = text(grammarMessages.TotpCode, 6, 6).regex(/^[0-9]{6}$/, grammarMessages.TotpCode)
  .describe(grammarMessages.TotpCode);
export const RecoveryCode = text(grammarMessages.RecoveryCode, 9, 9).regex(/^[A-Z2-7]{4}-[A-Z2-7]{4}$/, grammarMessages.RecoveryCode)
  .describe(grammarMessages.RecoveryCode);
