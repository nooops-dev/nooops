import { describe, expect, it } from "vitest";
import { DEFAULT_CATALOGUE, validateCatalogue, validateServiceDef } from "@nooops/shared";

describe("catalogue validation", () => {
  it("accepts the default curated catalogue", () => {
    expect(() => validateCatalogue(DEFAULT_CATALOGUE)).not.toThrow();
  });

  it("rejects plaintext http:// base_url", () => {
    const errs = validateServiceDef({
      id: "bad",
      name: "Bad",
      base_url: "http://api.example.com",
      auth_in: "header",
      auth_header: "Authorization",
    });
    expect(errs.some((e) => e.includes("https://"))).toBe(true);
  });

  it("rejects carrying both auth_header and auth_param", () => {
    const errs = validateServiceDef({
      id: "ambiguous",
      name: "Ambiguous",
      base_url: "https://api.example.com",
      auth_in: "header",
      auth_header: "Authorization",
      auth_param: "key",
    });
    expect(errs.some((e) => e.includes("auth_param"))).toBe(true);
  });

  it("marks high-privilege write services as non_inheritable", () => {
    const byId = new Map(DEFAULT_CATALOGUE.map((s) => [s.id, s]));
    expect(byId.get("stripe")?.non_inheritable).toBe(true);
    expect(byId.get("cloudflare-rw")?.non_inheritable).toBe(true);
    expect(byId.get("github-rw")?.non_inheritable).toBe(true);
    expect(byId.get("openai")?.non_inheritable).toBeUndefined();
  });
});
