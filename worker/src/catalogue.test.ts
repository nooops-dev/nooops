import { describe, expect, it } from "vitest";
import { DEFAULT_CATALOGUE, validateCatalogue, validateServiceDef } from "@nooops/shared";
import { applyCredentialInjection, buildPinnedUpstreamUrl } from "./inject.js";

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

  // Each case follows the provider's own documentation for where the key goes.
  it.each([
    ["itch-io", "/profile", "https://api.itch.io/profile", "Authorization", "Bearer KEY"],
    ["roblox", "/cloud/v2/users/1", "https://apis.roblox.com/cloud/v2/users/1", "x-api-key", "KEY"],
    ["modrinth", "/v2/user", "https://api.modrinth.com/v2/user", "Authorization", "KEY"],
    ["facebook", "/v27.0/me", "https://graph.facebook.com/v27.0/me", "Authorization", "Bearer KEY"],
    ["x-twitter", "/2/users/by/username/a", "https://api.x.com/2/users/by/username/a", "Authorization", "Bearer KEY"],
    ["tumblr", "/v2/blog/a/info", "https://api.tumblr.com/v2/blog/a/info?api_key=KEY", null, null],
    ["anthropic", "/v1/models", "https://api.anthropic.com/v1/models", "x-api-key", "KEY"],
    ["figma", "/v1/me", "https://api.figma.com/v1/me", "X-Figma-Token", "KEY"],
    ["riot-europe", "/riot/account/v1/active", "https://europe.api.riotgames.com/riot/account/v1/active", "X-Riot-Token", "KEY"],
    ["fal", "/fal-ai/flux", "https://queue.fal.run/fal-ai/flux", "Authorization", "Key KEY"],
    ["buzzsprout", "/api/podcasts", "https://www.buzzsprout.com/api/podcasts", "Authorization", "Token token=KEY"],
    ["torn", "/v2/key/info", "https://api.torn.com/v2/key/info", "Authorization", "ApiKey KEY"],
    ["discord", "/api/v10/users/@me", null, null, null],
    ["discord", "/api/v10/gateway/bot", "https://discord.com/api/v10/gateway/bot", "Authorization", "Bot KEY"],
    ["discogs", "/oauth/identity", "https://api.discogs.com/oauth/identity", "Authorization", "Discogs token=KEY"],
    ["freesound", "/apiv2/search/", "https://freesound.org/apiv2/search/", "Authorization", "Token KEY"],
    ["unsplash", "/photos", "https://api.unsplash.com/photos", "Authorization", "Client-ID KEY"],
    ["steam", "/ISteamNews/GetNewsForApp/v2/?appid=440", "https://api.steampowered.com/ISteamNews/GetNewsForApp/v2/?appid=440&key=KEY", null, null],
    ["youtube", "/youtube/v3/videos?part=id", "https://youtube.googleapis.com/youtube/v3/videos?part=id&key=KEY", null, null],
    ["lastfm", "/2.0/?format=json", "https://ws.audioscrobbler.com/2.0/?format=json&api_key=KEY", null, null],
  ])("sends the %s key where the provider expects it (%s)", (id, path, url, header, value) => {
    const service = DEFAULT_CATALOGUE.find((s) => s.id === id)!;
    if (url === null) {
      expect(() => buildPinnedUpstreamUrl(service.base_url, path)).toThrow();
      return;
    }
    const out = applyCredentialInjection([], buildPinnedUpstreamUrl(service.base_url, path), service, "KEY");
    expect(out.url.toString()).toBe(url);
    expect(out.headers).toEqual(header === null ? [] : [[header, value]]);
  });

  it("tells people where to get every built-in key", () => {
    for (const s of DEFAULT_CATALOGUE) {
      expect(s.signup_url, s.id).toMatch(/^https:\/\//);
      expect((s.key_hint ?? "").length, s.id).toBeLessThan(200);
    }
  });

  it("does not let keys that can post or sell be shared across a whole account", () => {
    const byId = new Map(DEFAULT_CATALOGUE.map((s) => [s.id, s]));
    for (const id of ["facebook", "instagram", "threads", "whatsapp", "meta-ads", "linkedin", "buffer", "printful", "topgg"]) {
      expect(byId.get(id)?.non_inheritable, id).toBe(true);
    }
  });

  it("keeps extra headers a provider needs next to the key", () => {
    const twitch = DEFAULT_CATALOGUE.find((s) => s.id === "twitch")!;
    const out = applyCredentialInjection(
      [["Client-Id", "public-client-id"]],
      buildPinnedUpstreamUrl(twitch.base_url, "/helix/games/top"),
      twitch,
      "KEY",
    );
    expect(out.headers).toEqual([["Client-Id", "public-client-id"], ["Authorization", "Bearer KEY"]]);
  });
});
