import { expect, it } from "vitest";
import { checkAndIncrementRateLimit } from "./ratelimit.js";

it("permits unlimited requests without a counter and rejects invalid negative limits", async () => {
  const db = { prepare: () => { throw new Error("should not query database"); } } as unknown as D1Database;
  expect(await checkAndIncrementRateLimit(db, "device:key", 0)).toEqual({ allowed: true, retryAfterSec: 0 });
  expect((await checkAndIncrementRateLimit(db, "device:key", -1)).allowed).toBe(false);
});
