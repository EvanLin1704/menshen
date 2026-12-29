export const REDACTED = "[redacted]";
export const URI_LIMIT = 512;
export const TEXT_LIMIT = 200;
const unsafe = /[\p{C}\p{Zl}\p{Zp}]/gu;
const bareName = /^[A-Za-z0-9_.[\]-]{1,64}$/;

const clean = (value: string): string => value.replace(unsafe, "");
const clip = (value: string, limit: number): string => {
  if (value.length <= limit) return value;
  const end = /[\ud800-\udbff]/.test(value.charAt(limit - 2)) ? limit - 2 : limit - 1;
  return `${value.slice(0, end)}…`;
};
const plain = (value: string): string => value.replace(/%(?:2D|3[0-9]|4[1-9A-F]|5[0-9AF]|6[1-9A-F]|7[0-9A])/gi, (code) => String.fromCharCode(Number.parseInt(code.slice(1), 16)));
const tokens = (value: string): string => value.replace(/[A-Za-z0-9_-]{32,}/g, (run) => /[A-Za-z]/.test(run) && /[0-9]/.test(run) ? REDACTED : run);

const emails = (value: string): string => value.replace(/[^\s/,;:<>()"']+/g, (word) => {
  const at = word.search(/@|%40/);
  return at > 0 && word.indexOf(".", at) > 0 ? REDACTED : word;
});

function path(value: string): string {
  return value.split("/").map((segment) => segment.split(";").map((part, index) => {
    const equals = index === 0 ? -1 : part.indexOf("=");
    return equals < 0 ? emails(tokens(plain(part))) : `${tokens(plain(part.slice(0, equals)))}=${REDACTED}`;
  }).join(";")).join("/");
}
function query(value: string): string {
  return value.split("&").map((pair) => {
    const equals = pair.indexOf("="), name = plain(equals < 0 ? pair : pair.slice(0, equals));
    if (equals < 0) return name === "" || (bareName.test(name) && tokens(name) === name) ? name : REDACTED;
    return `${emails(tokens(name))}=${REDACTED}`;
  }).join("&");
}
function target(value: string): string {
  const [beforeFragment = ""] = value.split("#");
  const mark = beforeFragment.indexOf("?");
  return mark < 0 ? path(beforeFragment) : `${path(beforeFragment.slice(0, mark))}?${query(beforeFragment.slice(mark + 1))}`;
}
function address(value: string): string {
  const match = /^([a-z][a-z0-9+.-]{0,20}):\/\/([^/?#]*)(.*)$/i.exec(value);
  if (!match) return target(value);
  const authority = match[2]!;
  return `${match[1]}://${authority.slice(authority.lastIndexOf("@") + 1)}${target(match[3]!)}`;
}
export const redactUri = (value: string): string => clip(address(clean(value)), URI_LIMIT);
export const redactReferer = (value: string): string => clip(address(clean(value)), TEXT_LIMIT);
export const redactText = (value: string, limit = TEXT_LIMIT): string => clip(emails(tokens(clean(value))), limit);
export const redactedPath = (value: string): string => redactUri(value).split("?")[0]!;
