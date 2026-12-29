import { createHash, createPrivateKey, sign } from "node:crypto";
import key from "./test-key.json";

const privateKey = createPrivateKey({ key, format: "jwk" });
const x = Buffer.from(key.x, "base64url"), y = Buffer.from(key.y, "base64url");
const cose = Buffer.concat([Buffer.from("a5010203262001215820", "hex"), x, Buffer.from("225820", "hex"), y]);
const id = Buffer.alloc(32, 0x27);
export const credentialId = id.toString("base64url");
const digest = (value: string | Buffer) => createHash("sha256").update(value).digest();
const encode = (value: Buffer) => value.toString("base64url");
function authenticatorData(rpID: string, flags: number, counter: number) {
  const count = Buffer.alloc(4); count.writeUInt32BE(counter);
  return Buffer.concat([digest(rpID), Buffer.from([flags]), count]);
}
function clientData(type: string, challenge: string, origin: string, crossOrigin = false) {
  return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin }));
}
export function registration(challenge: string, origin = "http://localhost", rpID = "localhost", flags = 0x45) {
  const length = Buffer.alloc(2); length.writeUInt16BE(id.length);
  const auth = Buffer.concat([authenticatorData(rpID, flags, 0), Buffer.alloc(16), length, id, cose]);
  const attestation = Buffer.concat([Buffer.from("a363666d74646e6f6e656761747453746d74a068617574684461746158", "hex"), Buffer.from([auth.length]), auth]);
  return { id: credentialId, rawId: credentialId, type: "public-key", clientExtensionResults: {}, response: {
    clientDataJSON: encode(clientData("webauthn.create", challenge, origin)), attestationObject: encode(attestation), transports: ["internal"],
  } };
}
export function assertion(challenge: string, userHandle: string, { origin = "http://localhost", rpID = "localhost", counter = 1, flags = 0x05,
  crossOrigin = false }: { origin?: string; rpID?: string; counter?: number; flags?: number; crossOrigin?: boolean } = {}) {
  const client = clientData("webauthn.get", challenge, origin, crossOrigin), auth = authenticatorData(rpID, flags, counter);
  const signature = sign("sha256", Buffer.concat([auth, digest(client)]), privateKey);
  return { id: credentialId, rawId: credentialId, type: "public-key", clientExtensionResults: {}, response: {
    clientDataJSON: encode(client), authenticatorData: encode(auth), signature: encode(signature), userHandle,
  } };
}
