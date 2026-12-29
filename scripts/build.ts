import { resolve } from "node:path";

const uiBuild = Bun.spawn([process.execPath, "run", "--cwd", resolve(import.meta.dir, "../ui"), "build"], {
  env: {
    PATH: process.env["PATH"] ?? "",
    TMPDIR: process.env["TMPDIR"] ?? "/tmp",
    NG_CLI_ANALYTICS: "false",
  },
  stdin: "inherit",
  stdout: "inherit",
  stderr: "inherit",
});
const exitCode = await uiBuild.exited;
if (exitCode !== 0) {
  process.exitCode = exitCode;
} else {
  console.info("UI production build complete. Server build is owned by T0.3.");
}
