import { describe, expect, it } from "vitest";
import { validateCatalogue, validateServiceDef } from "@nooops/shared";
import { CATALOGUE } from "./catalogue.js";
import { applyCredentialInjection, buildPinnedUpstreamUrl } from "./inject.js";

describe("catalogue validation", () => {
  it("accepts the default curated catalogue", () => {
    expect(() => validateCatalogue(CATALOGUE)).not.toThrow();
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
    const byId = new Map(CATALOGUE.map((s) => [s.id, s]));
    expect(byId.get("stripe")?.non_inheritable).toBe(true);
    expect(byId.get("cloudflare-rw")?.non_inheritable).toBe(true);
    expect(byId.get("github-rw")?.non_inheritable).toBe(true);
    expect(byId.get("openai")?.non_inheritable).toBeUndefined();
  });

  // Each case follows the provider's own documentation for where the key goes.
  it.each([
    ["soniox", "/v1/models", "https://api.soniox.com/v1/models", "Authorization", "Bearer KEY"],
    ["speechmatics", "/v2/jobs/", "https://eu1.asr.api.speechmatics.com/v2/jobs/", "Authorization", "Bearer KEY"],
    ["rev-ai", "/speechtotext/v1/account", "https://api.rev.ai/speechtotext/v1/account", "Authorization", "Bearer KEY"],
    ["gladia", "/v2/pre-recorded", "https://api.gladia.io/v2/pre-recorded", "x-gladia-key", "KEY"],
    ["lemonfox", "/v1/audio/voices", "https://api.lemonfox.ai/v1/audio/voices", "Authorization", "Bearer KEY"],
    ["sonix", "/v1/media", "https://api.sonix.ai/v1/media", "Authorization", "Bearer KEY"],
    ["happy-scribe", "/api/v1/organizations", "https://www.happyscribe.com/api/v1/organizations", "Authorization", "Bearer KEY"],
    ["sarvam", "/text-to-speech/pronunciation-dictionary", "https://api.sarvam.ai/text-to-speech/pronunciation-dictionary", "api-subscription-key", "KEY"],
    ["gradium", "/api/voices/", "https://api.gradium.ai/api/voices/", "x-api-key", "KEY"],
    ["audd", "/", "https://api.audd.io/?api_token=KEY", null, null],
    ["fireflies", "/graphql", "https://api.fireflies.ai/graphql", "Authorization", "Bearer KEY"],
    ["recall-ai", "/api/v1/bot/", "https://us-east-1.recall.ai/api/v1/bot/", "Authorization", "Token KEY"],
    ["fathom", "/external/v1/meetings", "https://api.fathom.ai/external/v1/meetings", "X-Api-Key", "KEY"],
    ["tldv", "/v1alpha1/meetings", "https://pasta.tldv.io/v1alpha1/meetings", "x-api-key", "KEY"],
    ["meeting-baas", "/v2/bots", "https://api.meetingbaas.com/v2/bots", "x-meeting-baas-api-key", "KEY"],
    ["fish-audio", "/wallet/self/api-credit", "https://api.fish.audio/wallet/self/api-credit", "Authorization", "Bearer KEY"],
    ["murf", "/v1/speech/voices", "https://api.murf.ai/v1/speech/voices", "api-key", "KEY"],
    ["wellsaid", "/v1/tts/avatars", "https://api.wellsaidlabs.com/v1/tts/avatars", "X-Api-Key", "KEY"],
    ["speechify", "/v1/voices", "https://api.speechify.ai/v1/voices", "Authorization", "Bearer KEY"],
    ["smallest-ai", "/waves/v1/voice-cloning", "https://api.smallest.ai/waves/v1/voice-cloning", "Authorization", "Bearer KEY"],
    ["neuphonic", "/voices", "https://api.neuphonic.com/voices", "X-API-KEY", "KEY"],
    ["camb-ai", "/apis/list-voices", "https://client.camb.ai/apis/list-voices", "x-api-key", "KEY"],
    ["typecast", "/v3/voices", "https://api.typecast.ai/v3/voices", "X-API-KEY", "KEY"],
    ["cleanvoice", "/v1/account", "https://api.cleanvoice.ai/v1/account", "X-API-Key", "KEY"],
    ["auphonic", "/api/user.json", "https://auphonic.com/api/user.json", "Authorization", "Bearer KEY"],
    ["music-ai", "/v1/application", "https://api.music.ai/v1/application", "Authorization", "KEY"],
    ["sync-labs", "/v2/models", "https://api.sync.so/v2/models", "x-api-key", "KEY"],
    ["d-id", "/credits", "https://api.d-id.com/credits", "Authorization", "Basic KEY"],
    ["vapi", "/assistant", "https://api.vapi.ai/assistant", "Authorization", "Bearer KEY"],
    ["retell", "/list-voices", "https://api.retellai.com/list-voices", "Authorization", "Bearer KEY"],
    ["bland", "/v1/me", "https://api.bland.ai/v1/me", "Authorization", "Bearer KEY"],
    ["ultravox", "/api/calls", "https://api.ultravox.ai/api/calls", "X-API-Key", "KEY"],
    ["telnyx", "/v2/balance", "https://api.telnyx.com/v2/balance", "Authorization", "Bearer KEY"],
    ["daily", "/v1/", "https://api.daily.co/v1/", "Authorization", "Bearer KEY"],
    ["deepl", "/v2/usage", "https://api.deepl.com/v2/usage", "Authorization", "DeepL-Auth-Key KEY"],
    ["deepl-free", "/v2/usage", "https://api-free.deepl.com/v2/usage", "Authorization", "DeepL-Auth-Key KEY"],
    ["google-translate", "/language/translate/v2/languages", "https://translation.googleapis.com/language/translate/v2/languages", "x-goog-api-key", "KEY"],
    ["lokalise", "/api2/projects", "https://api.lokalise.com/api2/projects", "X-Api-Token", "KEY"],
    ["crowdin", "/api/v2/user", "https://api.crowdin.com/api/v2/user", "Authorization", "Bearer KEY"],
    ["phrase", "/v2/projects", "https://api.phrase.com/v2/projects", "Authorization", "token KEY"],
    ["together", "/v1/models", "https://api.together.ai/v1/models", "Authorization", "Bearer KEY"],
    ["fireworks", "/inference/v1/models", "https://api.fireworks.ai/inference/v1/models", "Authorization", "Bearer KEY"],
    ["cerebras", "/v1/models", "https://api.cerebras.ai/v1/models", "Authorization", "Bearer KEY"],
    ["sambanova", "/v1/chat/completions", "https://api.sambanova.ai/v1/chat/completions", "Authorization", "Bearer KEY"],
    ["cohere", "/v1/models", "https://api.cohere.com/v1/models", "Authorization", "Bearer KEY"],
    ["deepinfra", "/v1/me", "https://api.deepinfra.com/v1/me", "Authorization", "Bearer KEY"],
    ["baseten", "/v1/models", "https://inference.baseten.co/v1/models", "Authorization", "Bearer KEY"],
    ["voyage", "/v1/files", "https://api.voyageai.com/v1/files", "Authorization", "Bearer KEY"],
    ["jina", "/v1/batches", "https://api.jina.ai/v1/batches", "Authorization", "Bearer KEY"],
    ["moonshot", "/v1/models", "https://api.moonshot.ai/v1/models", "Authorization", "Bearer KEY"],
    ["zai", "/api/paas/v4/models", "https://api.z.ai/api/paas/v4/models", "Authorization", "Bearer KEY"],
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
    const service = CATALOGUE.find((s) => s.id === id)!;
    if (url === null) {
      expect(() => buildPinnedUpstreamUrl(service.base_url, path)).toThrow();
      return;
    }
    const out = applyCredentialInjection([], buildPinnedUpstreamUrl(service.base_url, path), service, "KEY");
    expect(out.url.toString()).toBe(url);
    expect(out.headers).toEqual(header === null ? [] : [[header, value]]);
  });

  it("tells people where to get every built-in key", () => {
    for (const s of CATALOGUE) {
      expect(s.signup_url, s.id).toMatch(/^https:\/\//);
      expect((s.key_hint ?? "").length, s.id).toBeLessThan(200);
    }
  });

  it("does not let keys that can post or sell be shared across a whole account", () => {
    const byId = new Map(CATALOGUE.map((s) => [s.id, s]));
    for (const id of ["facebook", "instagram", "threads", "whatsapp", "meta-ads", "linkedin", "buffer", "printful", "topgg"]) {
      expect(byId.get(id)?.non_inheritable, id).toBe(true);
    }
  });

  it("keeps extra headers a provider needs next to the key", () => {
    const twitch = CATALOGUE.find((s) => s.id === "twitch")!;
    const out = applyCredentialInjection(
      [["Client-Id", "public-client-id"]],
      buildPinnedUpstreamUrl(twitch.base_url, "/helix/games/top"),
      twitch,
      "KEY",
    );
    expect(out.headers).toEqual([["Client-Id", "public-client-id"], ["Authorization", "Bearer KEY"]]);
  });
});
