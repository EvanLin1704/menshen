import { join } from "node:path";
import { X509Certificate, createPrivateKey } from "node:crypto";
import { run } from "../adapters/spawn";
import { defaultFileSystem } from "../adapters/fs";
import type { FileSystem } from "../adapters/fs";

export async function ensureBootstrapCertificate(dataDir: string, opensslBinary: string, files: FileSystem = defaultFileSystem): Promise<void> {
  const parent = join(dataDir, "certs");
  const directory = join(parent, "bootstrap");
  const key = join(directory, "key.pem");
  const cert = join(directory, "cert.pem");
  files.exists(parent, "directory");
  files.exists(directory, "directory");
  const hasKey = files.exists(key, "file");
  const hasCert = files.exists(cert, "file");
  if (hasKey && hasCert) {
    const identity = new X509Certificate(files.readFile(cert));
    const privateKey = createPrivateKey(files.readFile(key));
    if (!identity.checkPrivateKey(privateKey) || privateKey.asymmetricKeyType !== "ec") {
      throw new Error("Bootstrap certificate and private key do not match");
    }
    files.chmod(key, 0o600);
    return;
  }
  if (hasKey || hasCert) throw new Error(`Incomplete bootstrap identity at ${directory}; restore the matching key.pem and cert.pem`);
  files.mkdir(parent);
  const staging = files.temporaryDirectory(join(parent, ".bootstrap-"));
  try {
    const stagedKey = files.resolve(join(staging, "key.pem"), "write");
    const stagedCert = files.resolve(join(staging, "cert.pem"), "write");
    const result = await run([opensslBinary, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-nodes", "-days", "3650", "-subj", "/CN=Menshen", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
      "-config", "/dev/null", "-keyout", stagedKey, "-out", stagedCert],
    { env: {}, timeoutMs: 15_000 });
    if (result.exitCode !== 0) throw new Error(`Bootstrap certificate generation failed (openssl exit ${result.exitCode})`);
    files.chmod(stagedKey, 0o600);
    files.chmod(stagedCert, 0o644);
    files.rename(staging, directory);
  } finally { files.remove(staging, true); }
}
