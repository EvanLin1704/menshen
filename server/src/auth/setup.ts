import { SetupRequestSchema } from "@npc/shared";
import { password } from "../adapters/password";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { UsersService } from "../users";
import { conflict, input, iso } from "./common";

export function createSetup(db: DatabaseConnection, users: UsersService, now: () => number) {
  return {
    startup(): void {
      db.execute("DELETE FROM settings WHERE key IN ('setup.token_hash', 'setup.token_expires_at')");
    },
    async prepare(value: unknown) {
      const data = input(SetupRequestSchema, value);
      if (users.hasUsers()) throw conflict("Setup already completed");
      const hash = await password.hash(data.password);
      return () => {
        if (users.hasUsers()) throw conflict("Setup already completed");
        const user = users.insert({ email: data.email, name: data.name, password: data.password, role: "admin", isDisabled: false }, hash);
        db.execute("INSERT INTO settings (key, value, updated_at) VALUES ('setup.completed_at', ?, ?)", [iso(now()), iso(now())]);
        if (data.language) db.execute("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('general.language', ?, ?)", [JSON.stringify(data.language), iso(now())]);
        return user;
      };
    },
  };
}
