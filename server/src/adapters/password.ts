export interface PasswordAdapter {
  hash(this: void, password: string): Promise<string>;
  verify(this: void, password: string, hash: string): Promise<boolean>;
}

export const password: PasswordAdapter = {
  hash: (value) => Bun.password.hash(value, { algorithm: "argon2id", memoryCost: 19_456, timeCost: 2 }),
  verify: async (value, encoded) => {
    try {
      if (/^\$2[aby]\$/.test(encoded)) {
        return await Bun.password.verify(Buffer.from(value, "utf8").subarray(0, 72), encoded, "bcrypt");
      }
      return await Bun.password.verify(value, encoded, "argon2id");
    } catch { return false; }
  },
};
export const { hash, verify } = password;
