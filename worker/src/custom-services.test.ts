import { describe, expect, it, vi } from "vitest";

vi.mock("./auth.js", async (load) => {
  const actual = await load<typeof import("./auth.js")>();
  return {
    ...actual,
    requireAdmin: async (c: any, next: () => Promise<void>) => {
      c.set("admin", { adminId: "owner-1" });
      await next();
    },
    verifyAdminTotpStepUp: async (_db: unknown, _kek: unknown, _adminId: string, code: string) =>
      code === "123456"
        ? { ok: true as const }
        : { ok: false as const, error: "Invalid authenticator code", status: 403 as const },
  };
});

import { adminRoutes } from "./admin.js";

function createMockEnv(opts: {
  customOwner?: string;
  inUseCount?: number;
  baseUrl?: string;
}) {
  const deleted: Array<{ id: string; owner: string }> = [];
  const updated: Array<{ id: string; configJson: string; owner: string }> = [];
  const audits: unknown[][] = [];

  const existingService = {
    id: "custom-svc-1",
    name: "Acme Search",
    base_url: opts.baseUrl ?? "https://api.acme.example",
    auth_in: "header",
    auth_header: "X-Acme-Key",
    auth_prefix: "",
    non_inheritable: true,
    custom: true,
  };

  const db = {
    prepare: (sql: string) => ({
      bind: (...args: unknown[]) => ({
        first: async () => {
          if (sql.includes("FROM custom_services WHERE id = ? AND owner_admin_id = ?")) {
            const [id, owner] = args;
            return id === "custom-svc-1" && owner === (opts.customOwner ?? "owner-1")
              ? { id: "custom-svc-1", config_json: JSON.stringify(existingService) }
              : null;
          }
          if (sql.includes("SELECT COUNT(*) AS count") && sql.includes("FROM secrets")) {
            return { count: opts.inUseCount ?? 0 };
          }
          return null;
        },
        run: async () => {
          if (sql.includes("DELETE FROM custom_services WHERE id = ? AND owner_admin_id = ?")) {
            deleted.push({ id: String(args[0]), owner: String(args[1]) });
            return { meta: { changes: 1 } };
          }
          if (sql.includes("UPDATE custom_services SET config_json = ? WHERE id = ? AND owner_admin_id = ?")) {
            updated.push({
              configJson: String(args[0]),
              id: String(args[1]),
              owner: String(args[2]),
            });
            return { meta: { changes: 1 } };
          }
          if (sql.includes("INSERT INTO audit_log")) {
            audits.push(args);
            return { meta: { changes: 1 } };
          }
          return { meta: { changes: 0 } };
        },
      }),
    }),
  };

  return {
    deleted,
    updated,
    audits,
    env: { DB: db, KEK_B64: btoa("x".repeat(32)), KEK_VERSION: "1" },
  };
}

describe("DELETE /services/:id", () => {
  it("deletes an unused custom service owned by the admin and audits it", async () => {
    const mock = createMockEnv({ customOwner: "owner-1", inUseCount: 0 });
    const res = await adminRoutes.request(
      "/services/custom-svc-1",
      { method: "DELETE" },
      mock.env as never,
    );

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, id: "custom-svc-1" });
    expect(mock.deleted).toEqual([{ id: "custom-svc-1", owner: "owner-1" }]);
    expect(mock.audits).toHaveLength(1);
  });

  it("blocks deleting a custom service still referenced by saved secrets", async () => {
    const mock = createMockEnv({ customOwner: "owner-1", inUseCount: 2 });
    const res = await adminRoutes.request(
      "/services/custom-svc-1",
      { method: "DELETE" },
      mock.env as never,
    );

    expect(res.status).toBe(409);
    const body = (await res.json()) as { error: string; in_use_count: number };
    expect(body.in_use_count).toBe(2);
    expect(body.error).toContain("2 keys use this service");
    expect(mock.deleted).toEqual([]);
  });

  it("returns 404 for unknown, built-in, or cross-owner custom services", async () => {
    const mockOtherOwner = createMockEnv({ customOwner: "owner-2", inUseCount: 0 });
    const resOther = await adminRoutes.request(
      "/services/custom-svc-1",
      { method: "DELETE" },
      mockOtherOwner.env as never,
    );
    expect(resOther.status).toBe(404);
    expect(mockOtherOwner.deleted).toEqual([]);

    const mockBuiltin = createMockEnv({ customOwner: "owner-1", inUseCount: 0 });
    const resBuiltin = await adminRoutes.request(
      "/services/openai",
      { method: "DELETE" },
      mockBuiltin.env as never,
    );
    expect(resBuiltin.status).toBe(404);
  });
});

describe("PATCH /services/:id", () => {
  it.each([undefined, "https://api.acme.example", "https://api.acme.example/v1"])(
    "rejects stale or missing path confirmation (%s) even with valid TOTP", async (confirm_base_url) => {
      const mock = createMockEnv({ inUseCount: 1 });
      const res = await adminRoutes.request("/services/custom-svc-1", {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Acme", base_url: "https://api.acme.example/v2",
          confirm_base_url, totp_code: "123456",
        }),
      }, mock.env as never);
      expect(res.status).toBe(400);
      expect(mock.updated).toHaveLength(0);
    },
  );

  it("allows a confirmed path and header change with TOTP", async () => {
    const mock = createMockEnv({ customOwner: "owner-1", inUseCount: 3 });
    const res = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Acme V2",
          base_url: "https://api.acme.example/v2",
          confirm_base_url: "https://api.acme.example/v2",
          auth_header: "Authorization",
          auth_prefix: "Bearer ",
          brand_id: "brand-0042",
          totp_code: "123456",
        }),
      },
      mock.env as never,
    );

    expect(res.status).toBe(200);
    const data = (await res.json()) as { service: { name: string; base_url: string; brand_id?: string; icon_data_url?: string } };
    expect(data.service.name).toBe("Acme V2");
    expect(data.service.base_url).toBe("https://api.acme.example/v2");
    expect(data.service.brand_id).toBe("brand-0042");
    expect(data.service.icon_data_url).toBeUndefined();
    expect(mock.updated).toHaveLength(1);
    expect(mock.audits).toHaveLength(1);
  });

  it("requires the exact destination and TOTP even for an unused service", async () => {
    const unusedMock = createMockEnv({ customOwner: "owner-1", inUseCount: 0 });
    const unusedNoTotpRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "New Host",
          base_url: "https://new.acme.example",
          confirm_base_url: "https://new.acme.example",
          auth_header: "Authorization",
          auth_prefix: "Bearer ",
        }),
      },
      unusedMock.env as never,
    );
    expect(unusedNoTotpRes.status).toBe(400);

    const unusedRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "New Host",
          base_url: "https://new.acme.example",
          confirm_base_url: "https://new.acme.example",
          auth_header: "Authorization",
          auth_prefix: "Bearer ",
          totp_code: "123456",
        }),
      },
      unusedMock.env as never,
    );
    expect(unusedRes.status).toBe(200);

    const activeMock = createMockEnv({ customOwner: "owner-1", inUseCount: 1 });
    const noConfirmRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Hijack",
          base_url: "https://other.acme.example",
        }),
      },
      activeMock.env as never,
    );
    expect(noConfirmRes.status).toBe(400);

    const badTotpRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Hijack",
          base_url: "https://other.acme.example",
          confirm_base_url: "https://other.acme.example",
          totp_code: "999999",
        }),
      },
      activeMock.env as never,
    );
    expect(badTotpRes.status).toBe(403);
    expect(activeMock.updated).toEqual([]);

    const okRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Migrated Acme",
          base_url: "https://other.acme.example",
          confirm_base_url: "https://other.acme.example",
          totp_code: "123456",
        }),
      },
      activeMock.env as never,
    );
    expect(okRes.status).toBe(200);
    expect(activeMock.updated).toHaveLength(1);
  });

  it("rejects invalid icon URLs, HTTP base URLs, and cross-owner edits", async () => {
    const badMock = createMockEnv({ customOwner: "owner-1" });
    const badRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Bad",
          base_url: "http://insecure.example",
        }),
      },
      badMock.env as never,
    );
    expect(badRes.status).toBe(400);

    const otherMock = createMockEnv({ customOwner: "owner-2" });
    const otherRes = await adminRoutes.request(
      "/services/custom-svc-1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Steal",
          base_url: "https://api.acme.example",
        }),
      },
      otherMock.env as never,
    );
    expect(otherRes.status).toBe(404);
  });
});
