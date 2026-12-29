import { ApiErrorCode } from "@npc/shared";
import { AuthError, invalidCredentials } from "../common";
import { CHALLENGE_MS } from "../sessions";

export interface Challenge {
  challenge: string; rpID: string; origin: string; expires: number;
  sessionId?: string; userId?: number; passwordHash?: string;
}
export function createChallenges(now: () => number) {
  const pending = new Map<string, Challenge>();
  return {
    put(key: string, value: Omit<Challenge, "expires">): void {
      for (const [id, item] of pending) if (item.expires <= now()) pending.delete(id);
      if (!pending.has(key) && pending.size >= 10000) throw new AuthError(429, ApiErrorCode.RateLimited, "Too many requests");
      pending.set(key, { ...value, expires: now() + CHALLENGE_MS });
    },
    take(key: string, origin: string, rpID: string): Challenge {
      const item = pending.get(key);
      pending.delete(key);
      if (!item || item.expires <= now() || item.origin !== origin || item.rpID !== rpID) throw invalidCredentials();
      return item;
    },
  };
}
