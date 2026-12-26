import { afterEach, expect, it, vi } from "vitest";
import { installedRepositories } from "./github-app.js";

afterEach(() => vi.unstubAllGlobals());

it("lists only installation repositories and paginates", async () => {
  const repo = { name: "demo", owner: { login: "team", type: "Organization" } };
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ installations: [{ id: 42 }] }))
    .mockResolvedValueOnce(Response.json({ repositories: Array(100).fill(repo) }))
    .mockResolvedValueOnce(Response.json({ repositories: [repo] }));
  vi.stubGlobal("fetch", fetch);
  expect(await installedRepositories({})).toHaveLength(101);
  expect(fetch.mock.calls.map(call => call[0])).toEqual([
    "https://api.github.com/user/installations?per_page=100&page=1",
    "https://api.github.com/user/installations/42/repositories?per_page=100&page=1",
    "https://api.github.com/user/installations/42/repositories?per_page=100&page=2",
  ]);
});

it("fails closed on denied installation access", async () => {
  vi.stubGlobal("fetch", async () => new Response(null, { status: 403 }));
  await expect(installedRepositories({})).rejects.toThrow();
});
