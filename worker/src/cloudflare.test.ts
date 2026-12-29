import { expect, it } from "vitest";
import * as entry from "./cloudflare.js";

it("exposes only the fetch handler as a Worker entry point", async () => {
  expect(Object.keys(entry)).toEqual(["default"]);
  const response = await entry.default.fetch(new Request("https://app.nooops.dev/api/health"));
  expect(response.status).toBe(200);
});
