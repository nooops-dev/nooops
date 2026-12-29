import { expect, it } from "vitest";
import app from "./index.js";
it("blocks registration and all enrollment endpoints", async () => {
  for (const path of ["/api/auth/register", "/api/auth/register/resend-email", "/api/auth/register/verify-email", "/api/auth/register/confirm"]) {
    const response = await app.request(path, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(response.status, path).toBe(403);
  }
});
