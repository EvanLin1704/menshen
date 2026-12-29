export function cvssScore(value: string): number | null {
  if (/^(?:10(?:\.0)?|[0-9](?:\.\d)?)$/.test(value)) return Number(value);
  if (!/^CVSS:3\.[01]\//.test(value)) return null;
  const pairs = value.split("/").slice(1).map((part) => part.split(":"));
  if (pairs.some((pair) => pair.length !== 2) || new Set(pairs.map((pair) => pair[0])).size !== pairs.length) return null;
  const metrics = new Map(pairs.map(([key = "", score = ""]) => [key, score]));
  const weight = (key: string, table: Record<string, number>) => Object.entries(table).find(([name]) => name === metrics.get(key))?.[1];
  const scope = metrics.get("S");
  if (scope !== "C" && scope !== "U") return null;
  const av = weight("AV", { N: .85, A: .62, L: .55, P: .2 }), ac = weight("AC", { L: .77, H: .44 });
  const pr = weight("PR", { N: .85, L: scope === "C" ? .68 : .62, H: scope === "C" ? .5 : .27 });
  const ui = weight("UI", { N: .85, R: .62 }), c = weight("C", { H: .56, L: .22, N: 0 }), i = weight("I", { H: .56, L: .22, N: 0 }), a = weight("A", { H: .56, L: .22, N: 0 });
  if (av === undefined || ac === undefined || pr === undefined || ui === undefined || c === undefined || i === undefined || a === undefined) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15;
  if (impact <= 0) return 0;
  const total = impact + 8.22 * av * ac * pr * ui;
  return Math.ceil(Math.round(Math.min(10, scope === "C" ? 1.08 * total : total) * 100000) / 10000) / 10;
}
