import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { run, start } from "./spawn";
import { openDatabase } from "./sqlite";
import { hash, verify } from "./password";
import { createLogger } from "./logger";
import { createTestLayout } from "../testing/fixtures";

describe("process adapter", () => {
  test("rejects shell strings, relative executables and invalid output caps", async () => {
    // @ts-expect-error Shell command strings are forbidden at the type boundary too.
    expect(() => start("/bin/echo nope", { env: {} })).toThrow(TypeError);
    expect(() => start(["echo", "nope"], { env: {} })).toThrow("absolute");
    // @ts-expect-error The asynchronous entry point has the same argv contract.
    await Promise.resolve(expect(run("/bin/echo nope", { env: {} })).rejects.toThrow(TypeError));
    expect(() => start([process.execPath], { env: {}, maxOutputBytes: -1 })).toThrow();
  });

  test("caps and drains both streams, preserves status and uses only explicit env", async () => {
    const result = await run([process.execPath, "-e",
      'process.stdout.write("x".repeat(200000));process.stderr.write("y".repeat(200000));process.exitCode=7'],
    { env: {}, maxOutputBytes: 128 });
    expect(result.exitCode).toBe(7);
    expect(result.stdout).toBe("x".repeat(128));
    expect(result.stderr).toBe("y".repeat(128));
    expect(result.stdoutTruncated && result.stderrTruncated).toBe(true);
    expect(result.durationMs).toBeGreaterThan(0);
    const environment = await run([process.execPath, "-e", "console.log(process.env.NPC_TEST_EXPLICIT, process.env.HOME)"],
      { env: { NPC_TEST_EXPLICIT: "yes" } });
    expect(environment.stdout.trim()).toBe("yes undefined");
  });

  test("kills a child that exceeds its deadline", async () => {
    const result = await run([process.execPath, "-e", "setInterval(()=>{}, 1000)"], { env: {}, timeoutMs: 40 });
    expect(result.exitCode).not.toBe(0);
    expect(result.durationMs).toBeLessThan(1000);
  });

});

test("sqlite uses WAL, migrates once in order, rolls back failures and creates an intact snapshot", () => {
  const fixture = createTestLayout();
  const { files } = fixture;
  const directory = fixture.config.dataDir;
  const db = openDatabase(join(directory, "main.sqlite"), files);
  let backup: ReturnType<typeof openDatabase> | undefined;
  try {
    db.migrate(); db.migrate();
    expect(db.query("PRAGMA journal_mode")[0]).toEqual({ journal_mode: "wal" });
    expect(db.query("PRAGMA foreign_keys")[0]).toEqual({ foreign_keys: 1 });
    expect(db.query("PRAGMA busy_timeout")[0]).toEqual({ timeout: 5000 });
    expect(db.query("SELECT name FROM schema_migrations")).toEqual([{ name: "0001_init.sql" }]);
    db.execute("INSERT INTO settings VALUES (?, ?, ?)", ["theme", "dark", new Date().toISOString()]);
    expect(() => db.migrate([
      { name: "0002_success.sql", sql: "CREATE TABLE should_rollback (id INTEGER)" },
      { name: "0003_failure.sql", sql: "INVALID SQL" },
    ])).toThrow();
    expect(db.query("SELECT name FROM sqlite_master WHERE name = 'should_rollback'")).toEqual([]);
    files.writeText(join(directory, "0003_second.sql"), "INSERT INTO settings VALUES ('third', 'ok', 'now')");
    files.writeText(join(directory, "0002_first.sql"), "INSERT INTO settings VALUES ('second', 'ok', 'now')");
    db.migrate(directory); db.migrate(directory);
    expect(db.query("SELECT name FROM schema_migrations ORDER BY name")).toHaveLength(3);
    db.backupTo(join(directory, "snapshot.sqlite"));
    backup = openDatabase(join(directory, "snapshot.sqlite"), files);
    expect(backup.query("SELECT value FROM settings WHERE key = ?", ["theme"])).toEqual([{ value: "dark" }]);
    expect(db.integrityCheck() && backup.integrityCheck()).toBe(true);
  } finally { backup?.close(); db.close(); fixture.cleanup(); }
});

test("argon2id password hashing uses explicit parameters and verifies a round trip", async () => {
  const encoded = await hash("test-only passphrase");
  expect(encoded).toContain("$argon2id$");
  expect(encoded).toContain("m=19456,t=2,");
  expect(await verify("test-only passphrase", encoded)).toBe(true);
  expect(await verify("different", encoded)).toBe(false);
});

test("JSON logger redacts nested secrets and protects its reserved fields", () => {
  const lines: string[] = [];
  createLogger("test", (line) => { lines.push(line); }).info("safe", {
    token: "hidden", Password: "hidden", nested: [{ apiKey: "hidden", authorization: "hidden", secret: "hidden", visible: 1 }],
    level: "fake", component: "fake",
  });
  expect(lines).toHaveLength(1);
  const line = lines[0] ?? "";
  expect(line).not.toContain("hidden");
  expect(JSON.parse(line) as unknown).toMatchObject({ component: "test", level: "info", msg: "safe", token: "[REDACTED]" });
});
