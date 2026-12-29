#!/usr/bin/env node

// src/index.ts
import * as fs8 from "node:fs";
import * as os5 from "node:os";
import * as path8 from "node:path";
import * as readline2 from "node:readline/promises";

// src/openface.ts
import { createPublicKey, verify } from "node:crypto";
function verifyWitnessResponse(result, keyId, witness, digest) {
  if (result?.preset !== "openface-witness" || result.key_id !== keyId || result.digest_hex !== digest || result.witness_id !== witness) {
    throw new Error("Unexpected OpenFace signing response.");
  }
  const { public_key_hex, signed_at, signature_hex, signature_v2_hex } = result;
  if (!signature_hex || !signature_v2_hex) {
    throw new Error("OpenFace requires v1 and v2 signatures. Use a dedicated key created with OpenFace compatibility enabled.");
  }
  if (typeof public_key_hex !== "string" || !/^[a-f0-9]{64}$/.test(public_key_hex) || typeof signed_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(signed_at) || !Number.isFinite(Date.parse(signed_at)) || new Date(signed_at).toISOString() !== signed_at.replace("Z", ".000Z") || typeof signature_hex !== "string" || !/^[a-f0-9]{128}$/.test(signature_hex) || typeof signature_v2_hex !== "string" || !/^[a-f0-9]{128}$/.test(signature_v2_hex)) {
    throw new Error("Malformed OpenFace signing response.");
  }
  const key = createPublicKey({ format: "jwk", key: {
    kty: "OKP",
    crv: "Ed25519",
    x: Buffer.from(public_key_hex, "hex").toString("base64url")
  } });
  const message = ["openface-witness-v2", witness, signed_at, digest].join("\n");
  if (!verify(null, Buffer.from(digest, "hex"), key, Buffer.from(signature_hex, "hex")) || !verify(null, Buffer.from(message), key, Buffer.from(signature_v2_hex, "hex"))) {
    throw new Error("OpenFace signature verification failed.");
  }
  return { witness_id: witness, public_key_hex, signed_at, signature_hex, signature_v2_hex };
}

// src/index.ts
import * as crypto8 from "node:crypto";
import { webcrypto } from "node:crypto";

// ../shared/src/types.ts
var ANSI_ESCAPE_RE = /\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
var BIDI_AND_INVISIBLE_RE = /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufe00-\ufe0f]/g;
var C0_C1_SINGLELINE_RE = /[\x00-\x1f\x7f-\x9f]/g;
function sanitizeSingleLineText(input) {
  if (typeof input !== "string" || !input) return "";
  return input.replace(ANSI_ESCAPE_RE, "").replace(BIDI_AND_INVISIBLE_RE, "").replace(/[\r\n\t]+/g, " ").replace(C0_C1_SINGLELINE_RE, "");
}

// ../shared/src/catalogue.ts
var VALID_PARAM_RE = /^[A-Za-z0-9_.-]+$/;
var VALID_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
var CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
var GOOGLE_SCOPE_PREFIX = "https://www.googleapis.com/auth/";
function validateServiceDef(s) {
  const errors = [];
  if (!s.id || !/^[a-z0-9-]+$/.test(s.id)) {
    errors.push(`${s.id || "<empty>"}: service id must be lowercase alphanumeric + '-'`);
  }
  if (!s.base_url.startsWith("https://")) {
    errors.push(`${s.id}: base_url must start with https://`);
  }
  try {
    const u = new URL(s.base_url);
    if (u.protocol !== "https:") {
      errors.push(`${s.id}: base_url protocol must be https:`);
    }
    if (u.username || u.password) {
      errors.push(`${s.id}: base_url must not contain userinfo credentials`);
    }
    if (u.search || u.hash) {
      errors.push(`${s.id}: base_url must not contain query parameters or fragments`);
    }
  } catch {
    errors.push(`${s.id}: base_url is not a valid URL`);
  }
  if (s.auth_in !== "google_sa" && s.auth_scope) {
    errors.push(`${s.id}: auth_scope is only valid when auth_in is "google_sa"`);
  }
  if (s.auth_in === "header") {
    const hdr = s.auth_header?.trim() ?? "";
    if (!hdr) {
      errors.push(`${s.id}: auth_header must not be empty in header mode`);
    } else if (!VALID_HEADER_NAME_RE.test(hdr)) {
      errors.push(`${s.id}: auth_header must be a valid HTTP header token without whitespace or control chars`);
    }
    if (s.auth_prefix !== void 0 && CONTROL_CHARS_RE.test(s.auth_prefix)) {
      errors.push(`${s.id}: auth_prefix must not contain CR, LF, or control characters`);
    }
    if (s.auth_param) {
      errors.push(`${s.id}: auth_param must not be set in header mode`);
    }
  } else if (s.auth_in === "query") {
    if (!s.auth_param?.trim()) {
      errors.push(`${s.id}: auth_param must not be empty in query mode`);
    } else if (!VALID_PARAM_RE.test(s.auth_param)) {
      errors.push(`${s.id}: auth_param may contain only letters, digits, '_', '-' and '.'`);
    }
    if (s.auth_header || s.auth_prefix) {
      errors.push(`${s.id}: auth_header/auth_prefix must not be set in query mode`);
    }
  } else if (s.auth_in === "google_sa") {
    if (!s.auth_scope?.trim()) {
      errors.push(`${s.id}: auth_scope is required in google_sa mode`);
    } else {
      const scopes = s.auth_scope.trim().split(/\s+/);
      if (!scopes.every((sc) => sc.startsWith(GOOGLE_SCOPE_PREFIX))) {
        errors.push(`${s.id}: auth_scope URLs must start with ${GOOGLE_SCOPE_PREFIX}`);
      }
    }
    if (s.auth_header || s.auth_param) {
      errors.push(`${s.id}: google_sa must not set auth_header or auth_param`);
    }
  }
  return errors;
}
function validateCatalogue(services) {
  const seen = /* @__PURE__ */ new Set();
  const allErrors = [];
  for (const s of services) {
    if (seen.has(s.id)) {
      allErrors.push(`duplicate service id: ${s.id}`);
    }
    seen.add(s.id);
    allErrors.push(...validateServiceDef(s));
  }
  if (allErrors.length > 0) {
    throw new Error(`Invalid catalogue:
- ${allErrors.join("\n- ")}`);
  }
}
var DEFAULT_CATALOGUE = [
  {
    id: "openai",
    name: "OpenAI",
    base_url: "https://api.openai.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://platform.openai.com/api-keys"
  },
  {
    id: "deepseek",
    name: "DeepSeek",
    base_url: "https://api.deepseek.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://platform.deepseek.com/api_keys"
  },
  {
    id: "tavily",
    name: "Tavily",
    base_url: "https://api.tavily.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://tavily.com/",
    cost_per_call_cad: 8e-3
  },
  {
    id: "pexels",
    name: "Pexels",
    base_url: "https://api.pexels.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    signup_url: "https://www.pexels.com/api/"
  },
  {
    id: "elevenlabs",
    name: "ElevenLabs",
    base_url: "https://api.elevenlabs.io",
    auth_in: "header",
    auth_header: "xi-api-key",
    auth_prefix: "",
    signup_url: "https://elevenlabs.io/"
  },
  {
    id: "resend",
    name: "Resend",
    base_url: "https://api.resend.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://resend.com/api-keys"
  },
  {
    id: "stripe",
    name: "Stripe",
    base_url: "https://api.stripe.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://dashboard.stripe.com/apikeys"
  },
  {
    id: "cloudflare",
    name: "Cloudflare",
    base_url: "https://api.cloudflare.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://dash.cloudflare.com/profile/api-tokens"
  },
  {
    id: "cloudflare-rw",
    name: "Cloudflare (Read/Write)",
    base_url: "https://api.cloudflare.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://dash.cloudflare.com/profile/api-tokens"
  },
  {
    id: "github",
    name: "GitHub",
    base_url: "https://api.github.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://github.com/settings/tokens"
  },
  {
    id: "github-rw",
    name: "GitHub (Read/Write)",
    base_url: "https://api.github.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://github.com/settings/tokens"
  },
  {
    id: "geocoding",
    name: "Google Maps Geocoding",
    base_url: "https://maps.googleapis.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://console.cloud.google.com/apis/credentials"
  },
  {
    id: "pagespeed",
    name: "Google PageSpeed Insights",
    base_url: "https://www.googleapis.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://console.cloud.google.com/apis/credentials"
  },
  {
    id: "gsc",
    name: "Google Search Console",
    base_url: "https://searchconsole.googleapis.com",
    auth_in: "google_sa",
    auth_scope: "https://www.googleapis.com/auth/webmasters.readonly",
    signup_url: "https://console.cloud.google.com/iam-admin/serviceaccounts"
  },
  {
    id: "stitch",
    name: "Google Stitch",
    base_url: "https://stitch.googleapis.com",
    auth_in: "header",
    auth_header: "X-Goog-Api-Key",
    auth_prefix: "",
    signup_url: "https://stitch.withgoogle.com/settings"
  },
  // Games
  {
    id: "itch-io",
    name: "itch.io",
    base_url: "https://api.itch.io",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://itch.io/user/settings/api-keys"
  },
  {
    id: "steam",
    name: "Steam Web API",
    base_url: "https://api.steampowered.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://steamcommunity.com/dev/apikey"
  },
  {
    id: "twitch",
    name: "Twitch",
    base_url: "https://api.twitch.tv",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://dev.twitch.tv/console/apps"
  },
  {
    id: "igdb",
    name: "IGDB",
    base_url: "https://api.igdb.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://dev.twitch.tv/console/apps"
  },
  {
    id: "rawg",
    name: "RAWG Video Games Database",
    base_url: "https://api.rawg.io",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://rawg.io/apidocs"
  },
  {
    id: "steamgriddb",
    name: "SteamGridDB",
    base_url: "https://www.steamgriddb.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://www.steamgriddb.com/profile/preferences/api"
  },
  {
    id: "isthereanydeal",
    name: "IsThereAnyDeal",
    base_url: "https://api.isthereanydeal.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://isthereanydeal.com/apps/my/"
  },
  {
    id: "roblox",
    name: "Roblox Open Cloud",
    base_url: "https://apis.roblox.com",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://create.roblox.com/dashboard/credentials"
  },
  {
    id: "modrinth",
    name: "Modrinth",
    base_url: "https://api.modrinth.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://modrinth.com/settings/pats"
  },
  {
    id: "curseforge",
    name: "CurseForge",
    base_url: "https://api.curseforge.com",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://console.curseforge.com/"
  },
  {
    id: "nexusmods",
    name: "Nexus Mods",
    base_url: "https://api.nexusmods.com",
    auth_in: "header",
    auth_header: "apikey",
    auth_prefix: "",
    signup_url: "https://www.nexusmods.com/users/myaccount?tab=api"
  },
  {
    id: "hypixel",
    name: "Hypixel",
    base_url: "https://api.hypixel.net",
    auth_in: "header",
    auth_header: "API-Key",
    auth_prefix: "",
    signup_url: "https://developer.hypixel.net/dashboard"
  },
  {
    id: "pubg",
    name: "PUBG",
    base_url: "https://api.pubg.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://developer.pubg.com/"
  },
  {
    id: "bungie",
    name: "Bungie.net",
    base_url: "https://www.bungie.net",
    auth_in: "header",
    auth_header: "X-API-Key",
    auth_prefix: "",
    signup_url: "https://www.bungie.net/en/Application"
  },
  {
    id: "faceit",
    name: "FACEIT",
    base_url: "https://open.faceit.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://developers.faceit.com/"
  },
  {
    id: "startgg",
    name: "start.gg",
    base_url: "https://api.start.gg",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://start.gg/admin/profile/developer"
  },
  {
    id: "lichess",
    name: "Lichess",
    base_url: "https://lichess.org",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://lichess.org/account/oauth/token"
  },
  {
    id: "discord",
    name: "Discord Bot",
    base_url: "https://discord.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bot ",
    non_inheritable: true,
    signup_url: "https://discord.com/developers/applications"
  },
  // Music and events
  {
    id: "lastfm",
    name: "Last.fm",
    base_url: "https://ws.audioscrobbler.com",
    auth_in: "query",
    auth_param: "api_key",
    signup_url: "https://www.last.fm/api/account/create"
  },
  {
    id: "discogs",
    name: "Discogs",
    base_url: "https://api.discogs.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Discogs token=",
    signup_url: "https://www.discogs.com/settings/developers"
  },
  {
    id: "genius",
    name: "Genius",
    base_url: "https://api.genius.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://genius.com/api-clients"
  },
  {
    id: "listenbrainz",
    name: "ListenBrainz",
    base_url: "https://api.listenbrainz.org",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Token ",
    signup_url: "https://listenbrainz.org/settings/"
  },
  {
    id: "freesound",
    name: "Freesound",
    base_url: "https://freesound.org",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Token ",
    signup_url: "https://freesound.org/apiv2/apply/"
  },
  {
    id: "jamendo",
    name: "Jamendo",
    base_url: "https://api.jamendo.com",
    auth_in: "query",
    auth_param: "client_id",
    signup_url: "https://devportal.jamendo.com/"
  },
  {
    id: "setlistfm",
    name: "setlist.fm",
    base_url: "https://api.setlist.fm",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://www.setlist.fm/settings/api"
  },
  {
    id: "ticketmaster",
    name: "Ticketmaster Discovery",
    base_url: "https://app.ticketmaster.com",
    auth_in: "query",
    auth_param: "apikey",
    signup_url: "https://developer.ticketmaster.com/"
  },
  // Video, film and TV
  {
    id: "youtube",
    name: "YouTube Data",
    base_url: "https://youtube.googleapis.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://console.cloud.google.com/apis/credentials"
  },
  {
    id: "vimeo",
    name: "Vimeo",
    base_url: "https://api.vimeo.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developer.vimeo.com/apps"
  },
  {
    id: "bunny-stream",
    name: "Bunny Stream",
    base_url: "https://video.bunnycdn.com",
    auth_in: "header",
    auth_header: "AccessKey",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://dash.bunny.net/stream"
  },
  {
    id: "tmdb",
    name: "TMDB (The Movie Database)",
    base_url: "https://api.themoviedb.org",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://www.themoviedb.org/settings/api"
  },
  {
    id: "omdb",
    name: "OMDb",
    base_url: "https://www.omdbapi.com",
    auth_in: "query",
    auth_param: "apikey",
    signup_url: "https://www.omdbapi.com/apikey.aspx"
  },
  {
    id: "trakt",
    name: "Trakt",
    base_url: "https://api.trakt.tv",
    auth_in: "header",
    auth_header: "trakt-api-key",
    auth_prefix: "",
    signup_url: "https://trakt.tv/oauth/applications"
  },
  {
    id: "watchmode",
    name: "Watchmode",
    base_url: "https://api.watchmode.com",
    auth_in: "header",
    auth_header: "X-API-Key",
    auth_prefix: "",
    signup_url: "https://api.watchmode.com/requestApiKey"
  },
  {
    id: "fanart",
    name: "fanart.tv",
    base_url: "https://webservice.fanart.tv",
    auth_in: "query",
    auth_param: "api_key",
    signup_url: "https://fanart.tv/get-an-api-key/"
  },
  // Video, voice and image generation
  {
    id: "runway",
    name: "Runway",
    base_url: "https://api.dev.runwayml.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://dev.runwayml.com/"
  },
  {
    id: "luma",
    name: "Luma Dream Machine",
    base_url: "https://api.lumalabs.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://lumalabs.ai/dream-machine/api/keys"
  },
  {
    id: "heygen",
    name: "HeyGen",
    base_url: "https://api.heygen.com",
    auth_in: "header",
    auth_header: "X-Api-Key",
    auth_prefix: "",
    signup_url: "https://app.heygen.com/settings"
  },
  {
    id: "synthesia",
    name: "Synthesia",
    base_url: "https://api.synthesia.io",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    signup_url: "https://app.synthesia.io/"
  },
  {
    id: "shotstack",
    name: "Shotstack",
    base_url: "https://api.shotstack.io",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://dashboard.shotstack.io/"
  },
  {
    id: "creatomate",
    name: "Creatomate",
    base_url: "https://api.creatomate.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://creatomate.com/"
  },
  {
    id: "replicate",
    name: "Replicate",
    base_url: "https://api.replicate.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://replicate.com/account/api-tokens"
  },
  {
    id: "stability",
    name: "Stability AI",
    base_url: "https://api.stability.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://platform.stability.ai/account/keys"
  },
  {
    id: "assemblyai",
    name: "AssemblyAI",
    base_url: "https://api.assemblyai.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    signup_url: "https://www.assemblyai.com/dashboard/api-keys"
  },
  {
    id: "deepgram",
    name: "Deepgram",
    base_url: "https://api.deepgram.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Token ",
    signup_url: "https://console.deepgram.com/"
  },
  // Images, GIFs and creator shops
  {
    id: "unsplash",
    name: "Unsplash",
    base_url: "https://api.unsplash.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Client-ID ",
    signup_url: "https://unsplash.com/oauth/applications"
  },
  {
    id: "pixabay",
    name: "Pixabay",
    base_url: "https://pixabay.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://pixabay.com/api/docs/"
  },
  {
    id: "flickr",
    name: "Flickr",
    base_url: "https://api.flickr.com",
    auth_in: "query",
    auth_param: "api_key",
    signup_url: "https://www.flickr.com/services/apps/create/"
  },
  {
    id: "giphy",
    name: "GIPHY",
    base_url: "https://api.giphy.com",
    auth_in: "query",
    auth_param: "api_key",
    signup_url: "https://developers.giphy.com/dashboard/"
  },
  {
    id: "gumroad",
    name: "Gumroad",
    base_url: "https://api.gumroad.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://gumroad.com/settings/advanced"
  },
  // Social media
  {
    id: "facebook",
    name: "Facebook (Meta Graph API)",
    base_url: "https://graph.facebook.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.facebook.com/tools/explorer/",
    key_hint: "Paste an access token, not the App Secret on its own. For app-only calls, paste APP_ID|APP_SECRET as one value. User tokens last about 60 days."
  },
  {
    id: "instagram",
    name: "Instagram",
    base_url: "https://graph.instagram.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.facebook.com/apps/",
    key_hint: "This token lasts 60 days, then you need a new one."
  },
  {
    id: "threads",
    name: "Threads",
    base_url: "https://graph.threads.net",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.facebook.com/tools/explorer/",
    key_hint: "This token lasts 60 days, then you need a new one."
  },
  {
    id: "whatsapp",
    name: "WhatsApp Business",
    base_url: "https://graph.facebook.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://business.facebook.com/settings/",
    key_hint: "Use a system user token. The test token from the setup page stops working quickly."
  },
  {
    id: "meta-ads",
    name: "Meta Ads",
    base_url: "https://graph.facebook.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://business.facebook.com/settings/",
    key_hint: "Use a system user token. It can spend your ad budget if you give it that permission."
  },
  {
    id: "x-twitter",
    name: "X (Twitter)",
    base_url: "https://api.x.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://developer.x.com/en/portal/dashboard",
    key_hint: "Paste the Bearer Token. It reads public posts and profiles, but cannot post."
  },
  {
    id: "linkedin",
    name: "LinkedIn",
    base_url: "https://api.linkedin.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://www.linkedin.com/developers/tools/oauth/token-generator",
    key_hint: "This token lasts 60 days, then you need a new one."
  },
  {
    id: "pinterest",
    name: "Pinterest",
    base_url: "https://api.pinterest.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.pinterest.com/apps/",
    key_hint: "This token lasts 30 days, then you need a new one."
  },
  {
    id: "tumblr",
    name: "Tumblr",
    base_url: "https://api.tumblr.com",
    auth_in: "query",
    auth_param: "api_key",
    signup_url: "https://www.tumblr.com/oauth/apps",
    key_hint: "Paste the OAuth Consumer Key. It reads public blogs, but cannot post."
  },
  {
    id: "buffer",
    name: "Buffer",
    base_url: "https://api.buffer.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.buffer.com/guides/authentication.html"
  },
  {
    id: "ayrshare",
    name: "Ayrshare",
    base_url: "https://api.ayrshare.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://app.ayrshare.com/"
  },
  {
    id: "metricool",
    name: "Metricool",
    base_url: "https://app.metricool.com",
    auth_in: "header",
    auth_header: "X-Mc-Auth",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://help.metricool.com/en/article/basic-guide-for-api-integration-abukgf/"
  },
  // Writing and newsletters
  {
    id: "devto",
    name: "DEV Community (dev.to)",
    base_url: "https://dev.to",
    auth_in: "header",
    auth_header: "api-key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://dev.to/settings/extensions"
  },
  {
    id: "beehiiv",
    name: "beehiiv",
    base_url: "https://api.beehiiv.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.beehiiv.com/welcome/create-an-api-key"
  },
  {
    id: "kit",
    name: "Kit (ConvertKit)",
    base_url: "https://api.kit.com",
    auth_in: "header",
    auth_header: "X-Kit-Api-Key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://app.kit.com/account_settings/developer_settings"
  },
  {
    id: "notion",
    name: "Notion",
    base_url: "https://api.notion.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://www.notion.so/developers/tokens"
  },
  {
    id: "airtable",
    name: "Airtable",
    base_url: "https://api.airtable.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://airtable.com/create/tokens"
  },
  {
    id: "webflow",
    name: "Webflow",
    base_url: "https://api.webflow.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.webflow.com/data/reference/authentication/site-token"
  },
  // Podcasts
  {
    id: "transistor",
    name: "Transistor.fm",
    base_url: "https://api.transistor.fm",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://dashboard.transistor.fm/account"
  },
  {
    id: "buzzsprout",
    name: "Buzzsprout",
    base_url: "https://www.buzzsprout.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Token token=",
    non_inheritable: true,
    signup_url: "https://github.com/buzzsprout/buzzsprout-api"
  },
  {
    id: "listennotes",
    name: "Listen Notes",
    base_url: "https://listen-api.listennotes.com",
    auth_in: "header",
    auth_header: "X-ListenAPI-Key",
    auth_prefix: "",
    signup_url: "https://www.listennotes.com/api/"
  },
  {
    id: "epidemic-sound",
    name: "Epidemic Sound",
    base_url: "https://api.epidemicsound.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://developers.epidemicsound.com/"
  },
  // Video, voice and avatars
  {
    id: "submagic",
    name: "Submagic",
    base_url: "https://api.submagic.co",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://app.submagic.co/"
  },
  {
    id: "mirage-captions",
    name: "Captions (Mirage)",
    base_url: "https://api.mirage.app",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://platform.mirage.app/"
  },
  {
    id: "descript",
    name: "Descript",
    base_url: "https://descriptapi.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://help.descript.com/developers"
  },
  {
    id: "tavus",
    name: "Tavus",
    base_url: "https://tavusapi.com",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://maker.tavus.io/dev"
  },
  {
    id: "pika",
    name: "Pika",
    base_url: "https://api.dev.pika.art",
    auth_in: "header",
    auth_header: "X-API-Key",
    auth_prefix: "",
    signup_url: "https://dev.pika.art/keys"
  },
  {
    id: "minimax",
    name: "MiniMax (Hailuo)",
    base_url: "https://api.minimax.io",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://platform.minimax.io/user-center/basic-information/interface-key"
  },
  {
    id: "cartesia",
    name: "Cartesia",
    base_url: "https://api.cartesia.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://play.cartesia.ai/keys"
  },
  {
    id: "hume",
    name: "Hume",
    base_url: "https://api.cloud.hume.ai",
    auth_in: "header",
    auth_header: "X-Hume-Api-Key",
    auth_prefix: "",
    signup_url: "https://cloud.hume.ai/settings/organization/api-keys"
  },
  {
    id: "resemble",
    name: "Resemble AI",
    base_url: "https://app.resemble.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://app.resemble.ai/hub/api"
  },
  // AI images and design
  {
    id: "fal",
    name: "fal.ai",
    base_url: "https://queue.fal.run",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Key ",
    signup_url: "https://fal.ai/dashboard/keys"
  },
  {
    id: "ideogram",
    name: "Ideogram",
    base_url: "https://api.ideogram.ai",
    auth_in: "header",
    auth_header: "Api-Key",
    auth_prefix: "",
    signup_url: "https://developer.ideogram.ai/ideogram-api/api-setup"
  },
  {
    id: "leonardo",
    name: "Leonardo.ai",
    base_url: "https://cloud.leonardo.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://app.leonardo.ai/api-access"
  },
  {
    id: "flux",
    name: "FLUX (Black Forest Labs)",
    base_url: "https://api.bfl.ai",
    auth_in: "header",
    auth_header: "x-key",
    auth_prefix: "",
    signup_url: "https://dashboard.bfl.ai/"
  },
  {
    id: "recraft",
    name: "Recraft",
    base_url: "https://external.api.recraft.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://www.recraft.ai/app/api/api-keys"
  },
  {
    id: "krea",
    name: "Krea",
    base_url: "https://api.krea.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://www.krea.ai/app/api/keys"
  },
  {
    id: "magnific",
    name: "Magnific (Freepik)",
    base_url: "https://api.magnific.com",
    auth_in: "header",
    auth_header: "x-magnific-api-key",
    auth_prefix: "",
    signup_url: "https://www.magnific.com/developers/dashboard/api-key"
  },
  {
    id: "photoroom",
    name: "Photoroom",
    base_url: "https://image-api.photoroom.com",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://app.photoroom.com/api-dashboard"
  },
  {
    id: "figma",
    name: "Figma",
    base_url: "https://api.figma.com",
    auth_in: "header",
    auth_header: "X-Figma-Token",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://www.figma.com/settings"
  },
  {
    id: "google-fonts",
    name: "Google Fonts",
    base_url: "https://www.googleapis.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://console.cloud.google.com/apis/credentials"
  },
  // AI models
  {
    id: "anthropic",
    name: "Anthropic (Claude)",
    base_url: "https://api.anthropic.com",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://platform.claude.com/settings/keys"
  },
  {
    id: "gemini",
    name: "Google Gemini",
    base_url: "https://generativelanguage.googleapis.com",
    auth_in: "header",
    auth_header: "x-goog-api-key",
    auth_prefix: "",
    signup_url: "https://aistudio.google.com/apikey"
  },
  {
    id: "openrouter",
    name: "OpenRouter",
    base_url: "https://openrouter.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://openrouter.ai/keys"
  },
  {
    id: "mistral",
    name: "Mistral",
    base_url: "https://api.mistral.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://console.mistral.ai/api-keys"
  },
  {
    id: "groq",
    name: "Groq",
    base_url: "https://api.groq.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://console.groq.com/keys"
  },
  {
    id: "xai",
    name: "xAI (Grok)",
    base_url: "https://api.x.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://console.x.ai/"
  },
  {
    id: "perplexity",
    name: "Perplexity",
    base_url: "https://api.perplexity.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://console.perplexity.ai/project/keys"
  },
  {
    id: "huggingface",
    name: "Hugging Face",
    base_url: "https://huggingface.co",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://huggingface.co/settings/tokens"
  },
  {
    id: "huggingface-inference",
    name: "Hugging Face Inference",
    base_url: "https://router.huggingface.co",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://huggingface.co/settings/tokens"
  },
  // Selling and links
  {
    id: "patreon",
    name: "Patreon",
    base_url: "https://www.patreon.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://www.patreon.com/portal/registration/register-clients",
    key_hint: "Paste the Creator's Access Token. It lasts about 30 days, then you need a new one."
  },
  {
    id: "etsy",
    name: "Etsy",
    base_url: "https://api.etsy.com",
    auth_in: "header",
    auth_header: "x-api-key",
    auth_prefix: "",
    signup_url: "https://www.etsy.com/developers/your-apps",
    key_hint: "Paste KEYSTRING:SHARED_SECRET as one value. It reads public shops and listings."
  },
  {
    id: "printful",
    name: "Printful",
    base_url: "https://api.printful.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.printful.com/tokens/add-new-token"
  },
  {
    id: "printify",
    name: "Printify",
    base_url: "https://api.printify.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developers.printify.com/"
  },
  {
    id: "lemonsqueezy",
    name: "Lemon Squeezy",
    base_url: "https://api.lemonsqueezy.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://app.lemonsqueezy.com/settings/api"
  },
  {
    id: "polar",
    name: "Polar",
    base_url: "https://api.polar.sh",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://polar.sh/to/dashboard/settings/access-tokens"
  },
  {
    id: "payhip",
    name: "Payhip",
    base_url: "https://payhip.com",
    auth_in: "header",
    auth_header: "payhip-api-key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://payhip.com/api-reference"
  },
  {
    id: "sellfy",
    name: "Sellfy",
    base_url: "https://api.sellfy.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://api.sellfy.com/"
  },
  {
    id: "bitly",
    name: "Bitly",
    base_url: "https://api-ssl.bitly.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://dev.bitly.com/docs/getting-started/authentication"
  },
  {
    id: "dub",
    name: "Dub",
    base_url: "https://api.dub.co",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://app.dub.co/settings/tokens"
  },
  {
    id: "typeform",
    name: "Typeform",
    base_url: "https://api.typeform.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://www.typeform.com/developers/get-started/personal-access-token"
  },
  {
    id: "calendly",
    name: "Calendly",
    base_url: "https://api.calendly.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://developer.calendly.com/"
  },
  {
    id: "cal-com",
    name: "Cal.com",
    base_url: "https://api.cal.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://cal.com/docs/api-reference/v2/introduction"
  },
  // Game data, streaming and 3D
  {
    id: "riot-americas",
    name: "Riot Games (Americas)",
    base_url: "https://americas.api.riotgames.com",
    auth_in: "header",
    auth_header: "X-Riot-Token",
    auth_prefix: "",
    signup_url: "https://developer.riotgames.com/",
    key_hint: "A development key stops working after 24 hours. Register a personal key for longer use."
  },
  {
    id: "riot-europe",
    name: "Riot Games (Europe)",
    base_url: "https://europe.api.riotgames.com",
    auth_in: "header",
    auth_header: "X-Riot-Token",
    auth_prefix: "",
    signup_url: "https://developer.riotgames.com/",
    key_hint: "A development key stops working after 24 hours. Register a personal key for longer use."
  },
  {
    id: "riot-asia",
    name: "Riot Games (Asia)",
    base_url: "https://asia.api.riotgames.com",
    auth_in: "header",
    auth_header: "X-Riot-Token",
    auth_prefix: "",
    signup_url: "https://developer.riotgames.com/",
    key_hint: "A development key stops working after 24 hours. Register a personal key for longer use."
  },
  {
    id: "opendota",
    name: "OpenDota",
    base_url: "https://api.opendota.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://www.opendota.com/api-keys"
  },
  {
    id: "fortnite-api",
    name: "Fortnite-API.com",
    base_url: "https://fortnite-api.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    signup_url: "https://dash.fortnite-api.com/"
  },
  {
    id: "henrikdev",
    name: "HenrikDev (Valorant)",
    base_url: "https://api.henrikdev.xyz",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    signup_url: "https://api.henrikdev.xyz/dashboard/"
  },
  {
    id: "guildwars2",
    name: "Guild Wars 2",
    base_url: "https://api.guildwars2.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://account.arena.net/applications"
  },
  {
    id: "ballchasing",
    name: "Ballchasing (Rocket League)",
    base_url: "https://ballchasing.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://ballchasing.com/upload"
  },
  {
    id: "speedrun",
    name: "speedrun.com",
    base_url: "https://www.speedrun.com",
    auth_in: "header",
    auth_header: "X-API-Key",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://www.speedrun.com/api/auth"
  },
  {
    id: "retroachievements",
    name: "RetroAchievements",
    base_url: "https://retroachievements.org",
    auth_in: "query",
    auth_param: "y",
    signup_url: "https://api-docs.retroachievements.org/getting-started"
  },
  {
    id: "pandascore",
    name: "PandaScore (Esports)",
    base_url: "https://api.pandascore.co",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://app.pandascore.co/"
  },
  {
    id: "mobygames",
    name: "MobyGames",
    base_url: "https://api.mobygames.com",
    auth_in: "query",
    auth_param: "api_key",
    signup_url: "https://www.mobygames.com/info/api/"
  },
  {
    id: "boardgamegeek",
    name: "BoardGameGeek",
    base_url: "https://boardgamegeek.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://boardgamegeek.com/applications"
  },
  {
    id: "torn",
    name: "Torn",
    base_url: "https://api.torn.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "ApiKey ",
    signup_url: "https://www.torn.com/api.html"
  },
  {
    id: "openxbl",
    name: "OpenXBL (Xbox)",
    base_url: "https://api.xbl.io",
    auth_in: "header",
    auth_header: "X-Authorization",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://xbl.io/"
  },
  {
    id: "topgg",
    name: "Top.gg",
    base_url: "https://top.gg",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://docs.top.gg/authentication"
  },
  {
    id: "streamelements",
    name: "StreamElements",
    base_url: "https://api.streamelements.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://streamelements.com/dashboard/account/channels",
    key_hint: "Paste the JWT Token shown under Show secrets."
  },
  {
    id: "minecraft-uploads",
    name: "CurseForge Uploads (Minecraft)",
    base_url: "https://minecraft.curseforge.com",
    auth_in: "header",
    auth_header: "X-Api-Token",
    auth_prefix: "",
    non_inheritable: true,
    signup_url: "https://authors.curseforge.com/#/settings/api-tokens"
  },
  {
    id: "sketchfab",
    name: "Sketchfab",
    base_url: "https://api.sketchfab.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Token ",
    non_inheritable: true,
    signup_url: "https://sketchfab.com/developers"
  },
  {
    id: "meshy",
    name: "Meshy",
    base_url: "https://api.meshy.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://www.meshy.ai/developers/keys"
  },
  {
    id: "tripo3d",
    name: "Tripo3D",
    base_url: "https://openapi.tripo3d.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://developers.tripo3d.ai/en/keys"
  },
  {
    id: "inworld",
    name: "Inworld",
    base_url: "https://api.inworld.ai",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Basic ",
    signup_url: "https://platform.inworld.ai/api-keys",
    key_hint: "Paste the Base64 key exactly as the portal copies it."
  },
  {
    id: "convai",
    name: "Convai",
    base_url: "https://api.convai.com",
    auth_in: "header",
    auth_header: "CONVAI-API-KEY",
    auth_prefix: "",
    signup_url: "https://docs.convai.com/api-docs"
  }
];
validateCatalogue(DEFAULT_CATALOGUE);

// ../shared/src/ssh.ts
var ALLOWED_SSH_KEY_TYPES = /* @__PURE__ */ new Set([
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "ssh-rsa",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com"
]);
var BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
var SSH_USER_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,31}$/;
var BLOCKED_SSH_USERS = /* @__PURE__ */ new Set([
  "root",
  "administrator",
  "system",
  "guest",
  "__proto__",
  "constructor",
  "prototype",
  "con",
  "prn",
  "aux",
  "nul",
  "com1",
  "com2",
  "com3",
  "com4",
  "com5",
  "com6",
  "com7",
  "com8",
  "com9",
  "lpt1",
  "lpt2",
  "lpt3",
  "lpt4",
  "lpt5",
  "lpt6",
  "lpt7",
  "lpt8",
  "lpt9"
]);
var HOST_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
var HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
var IPV6_RE = /^[0-9a-fA-F:]{2,45}$/;
function isValidSshPort(port) {
  return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
}
function isValidLinuxUser(user) {
  if (typeof user !== "string" || !user || user !== user.trim()) return false;
  if (BLOCKED_SSH_USERS.has(user.toLowerCase())) return false;
  if (user.includes("..")) return false;
  return SSH_USER_RE.test(user);
}
function isValidSshHostSlug(slug) {
  if (typeof slug !== "string" || !slug || slug !== slug.trim()) return false;
  return HOST_SLUG_RE.test(slug);
}
function isValidSshHostname(hostname3) {
  if (typeof hostname3 !== "string" || !hostname3 || hostname3 !== hostname3.trim()) return false;
  if (hostname3.includes("..") || hostname3.startsWith("-")) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname3)) {
    const octets = hostname3.split(".").map(Number);
    return octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255);
  }
  if (/^[0-9.]+$/.test(hostname3)) {
    return false;
  }
  if (HOSTNAME_RE.test(hostname3)) return true;
  if (IPV6_RE.test(hostname3) && hostname3.includes(":") && !hostname3.includes(":::")) {
    const colons = hostname3.split(":").length - 1;
    return colons >= 2 && colons <= 7;
  }
  return false;
}
function parseOpenSshPublicKey(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 4096 || /[\r\n\0]/.test(trimmed)) return null;
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) return null;
  const type = parts[0];
  const keyBase64 = parts[1];
  if (!ALLOWED_SSH_KEY_TYPES.has(type)) return null;
  if (keyBase64.length < 32 || keyBase64.length > 3072 || keyBase64.length % 4 !== 0) return null;
  if (!BASE64_RE.test(keyBase64)) return null;
  let bin;
  try {
    bin = atob(keyBase64);
  } catch {
    return null;
  }
  if (bin.length < 4 + type.length + 4) return null;
  const typeLen = (bin.charCodeAt(0) << 24 >>> 0) + (bin.charCodeAt(1) << 16) + (bin.charCodeAt(2) << 8) + bin.charCodeAt(3);
  if (typeLen !== type.length) return null;
  const wireType = bin.slice(4, 4 + typeLen);
  if (wireType !== type) return null;
  if (type === "ssh-rsa" && bin.length < 275) return null;
  return {
    type,
    keyBase64,
    normalized: `${type} ${keyBase64}`
  };
}
async function sshPublicKeyFingerprint(keyBase64) {
  const bin = atob(keyBase64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  let out = "";
  const arr = new Uint8Array(digest);
  for (let i = 0; i < arr.length; i++) {
    out += String.fromCharCode(arr[i]);
  }
  return `SHA256:${btoa(out).replace(/=+$/, "")}`;
}
var STRICT_URL_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;
function normalizeSshAppOrigin(origin) {
  if (typeof origin === "string" && origin.trim()) {
    try {
      const parsed = new URL(origin.trim());
      if ((parsed.protocol === "https:" || parsed.protocol === "http:") && parsed.hostname && STRICT_URL_HOST_RE.test(parsed.hostname)) {
        return parsed.origin;
      }
    } catch {
    }
  }
  return "https://app.nooops.dev";
}
function sshHostInstallScript(origin) {
  const safeOrigin = normalizeSshAppOrigin(origin);
  const shOrigin = safeOrigin.replace(/'/g, "'\\''");
  return `#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:\${PATH:-}"
DEFAULT_NOOOPS_ORIGIN='${shOrigin}'

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: run this installer with sudo (e.g. curl -fsSL '\${DEFAULT_NOOOPS_ORIGIN}/ssh-host.sh' | sudo NOOOPS_HOST_TOKEN=... bash)" >&2
  exit 1
fi

JSON_RUNTIME=""
NODE_BIN=""
if command -v python3 >/dev/null 2>&1; then
  JSON_RUNTIME="python3"
elif [[ -x /usr/bin/node ]]; then
  JSON_RUNTIME="node"
  NODE_BIN="/usr/bin/node"
elif [[ -x /usr/local/bin/node ]]; then
  JSON_RUNTIME="node"
  NODE_BIN="/usr/local/bin/node"
else
  echo "Error: python3 or system node (/usr/bin/node or /usr/local/bin/node) is required." >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required." >&2
  exit 1
fi
if ! command -v sshd >/dev/null 2>&1; then
  echo "Error: OpenSSH server (sshd) is required." >&2
  exit 1
fi

NOOOPS_URL="\${NOOOPS_URL:-$DEFAULT_NOOOPS_ORIGIN}"
NOOOPS_URL="\${NOOOPS_URL%/}"
URL_RE='^https?://[][A-Za-z0-9._:-]+$'
TOKEN_RE='^nooops_host_[A-Za-z0-9_-]{16,128}$'
if [[ ! "$NOOOPS_URL" =~ $URL_RE ]]; then
  echo "Error: Invalid NOOOPS_URL (must be an http(s):// origin without path, quotes, or whitespace)." >&2
  exit 1
fi
if [[ "$NOOOPS_URL" == http://* ]]; then
  echo "Warning: NOOOPS_URL ($NOOOPS_URL) uses plain HTTP; SSH key sync and host token will traverse the network unencrypted unless tunnelled." >&2
fi

NOOOPS_HOST_TOKEN="\${NOOOPS_HOST_TOKEN:-}"
if [[ "\${NOOOPS_SSH_STRICT:-0}" == "1" ]]; then
  NOOOPS_SSH_STRICT="1"
else
  NOOOPS_SSH_STRICT="0"
fi
if [[ "\${NOOOPS_KICK_ON_REVOKE:-\${NOOOPS_SSH_STRICT}}" == "1" ]]; then
  NOOOPS_KICK_ON_REVOKE="1"
else
  NOOOPS_KICK_ON_REVOKE="0"
fi

DETECTED_USER="\${SUDO_USER:-}"
if [[ -z "$DETECTED_USER" || "$DETECTED_USER" == "root" ]]; then
  DETECTED_USER="$(awk -F: '$3>=1000 && $3<65534 && $1!="nobody"{print $1; exit}' /etc/passwd || true)"
fi

json_get() {
  local key="$1"
  if [[ "$JSON_RUNTIME" == "python3" ]]; then
    python3 -c '
import json, re, sys
try:
    d = json.loads(sys.stdin.read())
    cur = d
    for part in sys.argv[1].split("."):
        cur = cur.get(part) if isinstance(cur, dict) else None
    val = "" if cur is None else str(cur)
    val = re.sub(r"[\\x00-\\x1f\\x7f-\\x9f]", "", val)
    sys.stdout.write(val)
except Exception:
    pass
' "$key"
  else
    "$NODE_BIN" -e '
try {
  const fs = require("node:fs");
  const d = JSON.parse(fs.readFileSync(0, "utf8"));
  let cur = d;
  for (const part of process.argv[1].split(".")) {
    cur = cur && typeof cur === "object" ? cur[part] : undefined;
  }
  const val = cur == null ? "" : String(cur).replace(/[\\x00-\\x1f\\x7f-\\x9f]/g, "");
  process.stdout.write(val);
} catch {}
' "$key"
  fi
}

build_enroll_json() {
  if [[ "$JSON_RUNTIME" == "python3" ]]; then
    python3 -c '
import json, os, sys
payload = {
    "slug": sys.argv[1],
    "hostname": sys.argv[2],
    "port": int(sys.argv[3]) if sys.argv[3].isdigit() else 22,
    "host_pubkey": sys.argv[4],
    "allowed_users": [sys.argv[5]] if sys.argv[5] else [],
    "os": "linux/" + os.uname().release,
}
sys.stdout.write(json.dumps(payload))
' "$1" "$2" "$3" "$4" "$5"
  else
    "$NODE_BIN" -e '
const payload = {
  slug: process.argv[1],
  hostname: process.argv[2],
  port: Number(process.argv[3]) || 22,
  host_pubkey: process.argv[4],
  allowed_users: process.argv[5] ? [process.argv[5]] : [],
  os: "linux/" + require("node:os").release(),
};
process.stdout.write(JSON.stringify(payload));
' "$1" "$2" "$3" "$4" "$5"
  fi
}

if [[ -z "$NOOOPS_HOST_TOKEN" ]]; then
  echo "No NOOOPS_HOST_TOKEN provided -> starting 1-command phone-approved host registration..."
  HOST_PUBKEY=""
  for kf in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_rsa_key.pub; do
    if [[ -r "$kf" ]]; then
      HOST_PUBKEY="$(head -n 1 "$kf")"
      break
    fi
  done
  if [[ -z "$HOST_PUBKEY" ]]; then
    echo "Error: Could not find an OpenSSH host public key in /etc/ssh/." >&2
    exit 1
  fi
  DETECTED_SLUG="$(hostname -s 2>/dev/null || hostname | cut -d. -f1)"
  DETECTED_HOST="$(hostname -f 2>/dev/null || hostname)"
  if command -v tailscale >/dev/null 2>&1; then
    TS_RAW="$(tailscale status --json 2>/dev/null || true)"
    if [[ -n "$TS_RAW" ]]; then
      TS_DNS="$(printf '%s' "$TS_RAW" | json_get "Self.DNSName")"
      TS_DNS="\${TS_DNS%.}"
      if [[ -n "$TS_DNS" ]]; then DETECTED_HOST="$TS_DNS"; fi
    fi
  fi

  if [[ ! -d /run/sshd ]]; then
    install -d -m 0755 /run/sshd
  fi
  DETECTED_PORT="$( (sshd -T 2>/dev/null || true) | awk '$1=="port" && !f {print $2; f=1}' )"
  if [[ ! "$DETECTED_PORT" =~ ^[0-9]+$ ]] || (( DETECTED_PORT < 1 || DETECTED_PORT > 65535 )); then
    DETECTED_PORT="22"
  fi

  ENROLL_JSON="$(build_enroll_json "$DETECTED_SLUG" "$DETECTED_HOST" "$DETECTED_PORT" "$HOST_PUBKEY" "$DETECTED_USER")"

  START_RESP="$(curl -fsS --max-redirs 0 -X POST -H "Content-Type: application/json" -d "$ENROLL_JSON" "\${NOOOPS_URL}/api/ssh/host/enroll/start")"
  DEVICE_CODE="$(printf '%s' "$START_RESP" | json_get "device_code")"
  USER_CODE="$(printf '%s' "$START_RESP" | json_get "user_code")"
  PHRASE="$(printf '%s' "$START_RESP" | json_get "confirmation_phrase")"
  VERIFY_URL="$(printf '%s' "$START_RESP" | json_get "verification_uri_complete")"
  FINGERPRINT="$(printf '%s' "$START_RESP" | json_get "fingerprint")"

  if [[ ! "$DEVICE_CODE" =~ ^[A-Za-z0-9_-]{16,200}$ ]]; then
    echo "Error: Invalid device_code returned by server." >&2
    exit 1
  fi
  if [[ "$VERIFY_URL" != "\${NOOOPS_URL}/"* ]]; then
    echo "Error: Unexpected verification URL returned by server." >&2
    exit 1
  fi

  echo ""
  echo "============================================================"
  echo "  Approve this SSH host on your phone or dashboard:"
  echo "  URL:         $VERIFY_URL"
  echo "  Code:        $USER_CODE"
  echo "  Phrase:      $PHRASE"
  echo "  Host key:    $FINGERPRINT"
  echo "============================================================"
  echo "Waiting for approval (you can edit alias, host, and users on screen)..."

  for _i in $(seq 1 110); do
    sleep 5
    POLL_RESP="$(curl -sS --max-redirs 0 -X POST -H "Content-Type: application/json" -d "{\\"device_code\\":\\"$DEVICE_CODE\\"}" "\${NOOOPS_URL}/api/ssh/host/enroll/poll" || true)"
    STATUS="$(printf '%s' "$POLL_RESP" | json_get "status")"
    if [[ "$STATUS" == "approved" ]]; then
      NOOOPS_HOST_TOKEN="$(printf '%s' "$POLL_RESP" | json_get "host_token")"
      echo "Approved! Installing host sync..."
      break
    elif [[ "$STATUS" == "denied" || "$STATUS" == "expired" ]]; then
      echo "Error: Host enrollment $STATUS." >&2
      exit 1
    fi
  done

  if [[ -z "$NOOOPS_HOST_TOKEN" ]]; then
    echo "Error: Timed out waiting for host enrollment approval." >&2
    exit 1
  fi
fi

if [[ ! "$NOOOPS_HOST_TOKEN" =~ $TOKEN_RE ]]; then
  echo "Error: Invalid NOOOPS_HOST_TOKEN format." >&2
  exit 1
fi

install -d -m 0755 -o root -g root /etc/nooops
install -d -m 0755 -o root -g root /etc/ssh/nooops_keys
install -d -m 0755 -o root -g root /etc/ssh/nooops_emergency_keys
install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d

install -m 0600 -o root -g root /dev/null /etc/nooops/ssh-host.env
cat > /etc/nooops/ssh-host.env <<ENVEOF
NOOOPS_URL=\${NOOOPS_URL}
NOOOPS_HOST_TOKEN=\${NOOOPS_HOST_TOKEN}
NOOOPS_SSH_STRICT=\${NOOOPS_SSH_STRICT}
NOOOPS_KICK_ON_REVOKE=\${NOOOPS_KICK_ON_REVOKE}
ENVEOF
chmod 0600 /etc/nooops/ssh-host.env

install -m 0755 -o root -g root /dev/null /usr/local/bin/nooops-ssh-sync
cat > /usr/local/bin/nooops-ssh-sync <<'SYNCEOF'
#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

INITIAL_SYNC="0"
if [[ "\${1:-}" == "--initial" ]]; then
  INITIAL_SYNC="1"
fi

if [[ ! -r /etc/nooops/ssh-host.env ]]; then
  echo "Error: /etc/nooops/ssh-host.env is missing or unreadable." >&2
  exit 1
fi

NOOOPS_URL=""
NOOOPS_HOST_TOKEN=""
NOOOPS_SSH_STRICT="0"
NOOOPS_KICK_ON_REVOKE="0"

while IFS='=' read -r raw_key raw_val || [[ -n "$raw_key" ]]; do
  key="\${raw_key#"\${raw_key%%[![:space:]]*}"}"
  key="\${key%"\${key##*[![:space:]]}"}"
  [[ -z "$key" || "$key" == \\#* ]] && continue
  val="\${raw_val#"\${raw_val%%[![:space:]]*}"}"
  val="\${val%"\${val##*[![:space:]]}"}"
  if [[ ( "$val" == \\'*\\' && "$val" == *\\' ) || ( "$val" == \\"*\\" && "$val" == *\\" ) ]]; then
    val="\${val:1:\${#val}-2}"
  fi
  case "$key" in
    NOOOPS_URL) NOOOPS_URL="$val" ;;
    NOOOPS_HOST_TOKEN) NOOOPS_HOST_TOKEN="$val" ;;
    NOOOPS_SSH_STRICT) NOOOPS_SSH_STRICT="$val" ;;
    NOOOPS_KICK_ON_REVOKE) NOOOPS_KICK_ON_REVOKE="$val" ;;
  esac
done < /etc/nooops/ssh-host.env

NOOOPS_URL="\${NOOOPS_URL%/}"
URL_RE='^https?://[][A-Za-z0-9._:-]+$'
TOKEN_RE='^nooops_host_[A-Za-z0-9_-]{16,128}$'
if [[ ! "$NOOOPS_URL" =~ $URL_RE || ! "$NOOOPS_HOST_TOKEN" =~ $TOKEN_RE ]]; then
  echo "Error: Invalid NOOOPS_URL or NOOOPS_HOST_TOKEN in /etc/nooops/ssh-host.env" >&2
  exit 1
fi

RUN_DIR="/run"
[[ -d /run && -w /run ]] || RUN_DIR="/tmp"
OLD_UMASK="$(umask)"
umask 077
TMP_JSON="$(mktemp "\${RUN_DIR}/nooops-ssh-sync.XXXXXX.json")"
umask "$OLD_UMASK"
trap 'rm -f "$TMP_JSON"' EXIT

HTTP_CODE="$(printf 'header = "Authorization: Bearer %s"
' "\${NOOOPS_HOST_TOKEN}" | curl -sS --max-redirs 0 --max-time 8 --config - -w '%{http_code}' "\${NOOOPS_URL}/api/ssh/host/authorized-keys" -o "$TMP_JSON" || echo "000")"
if [[ "$HTTP_CODE" == "401" || "$HTTP_CODE" == "403" ]]; then
  # Host deleted or host token revoked: fail closed and clear NoOops-managed keys.
  rm -f /etc/ssh/nooops_keys/* 2>/dev/null || true
  if [[ "$INITIAL_SYNC" == "1" ]]; then
    echo "Error: Host token rejected (HTTP $HTTP_CODE)." >&2
    exit 1
  fi
  exit 0
fi
if [[ ! "$HTTP_CODE" =~ ^2[0-9][0-9]$ ]]; then
  if [[ "$INITIAL_SYNC" == "1" ]]; then
    echo "Error: Initial SSH key sync request failed (HTTP $HTTP_CODE)." >&2
    exit 1
  fi
  exit 0
fi

if command -v python3 >/dev/null 2>&1; then
  KICK_USERS="$(python3 -c '
import json, os, re, sys

tmp_json = sys.argv[1]
initial = sys.argv[2] == "1"
try:
    with open(tmp_json, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("users"), dict):
        raise ValueError("invalid users payload")
except Exception as exc:
    if initial:
        sys.stderr.write(f"Error: Invalid authorized-keys JSON: {exc}\\n")
        sys.exit(1)
    sys.exit(0)

keys_dir = "/etc/ssh/nooops_keys"
emerg_dir = "/etc/ssh/nooops_emergency_keys"
users = data["users"]
is_locked = bool(data.get("locked", False))
valid_user = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
blocked_users = {"root", "administrator", "system", "guest", "__proto__", "constructor", "prototype"}
valid_key = re.compile(
    r"^(?:expiry-time=\\x22[0-9]{14}Z?\\x22 )?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7e]{1,128})?$"
)
seen_users = set()
kicked = []

if os.path.isdir(emerg_dir):
    if is_locked:
        for entry in os.listdir(emerg_dir):
            if entry.startswith(".") or ".." in entry or entry.lower() in blocked_users or not valid_user.match(entry):
                continue
            src = os.path.join(emerg_dir, entry)
            dst = os.path.join(emerg_dir, f".locked.{entry}")
            if os.path.isfile(src) and not os.path.islink(src):
                os.replace(src, dst)
                os.chmod(dst, 0o600)
                kicked.append(entry)
    else:
        for entry in os.listdir(emerg_dir):
            if not entry.startswith(".locked."):
                continue
            user_name = entry[len(".locked."):]
            if ".." in user_name or user_name.lower() in blocked_users or not valid_user.match(user_name):
                continue
            src = os.path.join(emerg_dir, entry)
            dst = os.path.join(emerg_dir, user_name)
            if os.path.isfile(src) and not os.path.islink(src) and not os.path.exists(dst):
                os.replace(src, dst)
                os.chmod(dst, 0o644)

for user, keys in users.items():
    if not isinstance(user, str) or ".." in user or user.lower() in blocked_users or not valid_user.match(user):
        continue
    if not isinstance(keys, list):
        continue
    seen_users.add(user)
    clean_keys = []
    for raw in keys:
        if not isinstance(raw, str) or "\\r" in raw or "\\n" in raw:
            continue
        line = raw.strip()
        if valid_key.match(line):
            clean_keys.append(line)
    dest = os.path.join(keys_dir, user)
    prev_set = set()
    if os.path.isfile(dest) and not os.path.islink(dest):
        with open(dest, "r", encoding="utf-8", errors="replace") as pf:
            prev_set = {l.strip() for l in pf.read().splitlines() if l.strip()}
    next_set = set(clean_keys)
    removed = any(p not in next_set for p in prev_set)
    out = ("\\n".join(clean_keys) + "\\n") if clean_keys else ""
    tmp = os.path.join(keys_dir, f".{user}.tmp")
    with open(tmp, "w", encoding="utf-8") as tf:
        tf.write(out)
    os.chmod(tmp, 0o644)
    os.replace(tmp, dest)
    if removed:
        kicked.append(user)

for entry in os.listdir(keys_dir):
    if entry.startswith(".") or entry in seen_users:
        continue
    stale_path = os.path.join(keys_dir, entry)
    if os.path.isfile(stale_path) or os.path.islink(stale_path):
        try:
            os.unlink(stale_path)
        except OSError:
            pass
        removed = True
        if removed and ".." not in entry and entry.lower() not in blocked_users and valid_user.match(entry):
            kicked.append(entry)

if kicked:
    sys.stdout.write(" ".join(kicked))
' "$TMP_JSON" "$INITIAL_SYNC")"
else
  SYNC_NODE="/usr/bin/node"
  [[ -x "$SYNC_NODE" ]] || SYNC_NODE="/usr/local/bin/node"
  if [[ ! -x "$SYNC_NODE" ]]; then
    echo "Error: Neither python3 nor system node is available." >&2
    exit 1
  fi
  KICK_USERS="$("$SYNC_NODE" -e '
const fs = require("node:fs");
const path = require("node:path");
const initial = process.argv[2] === "1";
let data;
try {
  data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (!data || typeof data !== "object" || !data.users || typeof data.users !== "object" || Array.isArray(data.users)) {
    throw new Error("invalid users payload");
  }
} catch (err) {
  if (initial) {
    process.stderr.write("Error: Invalid authorized-keys JSON\\n");
    process.exit(1);
  }
  process.exit(0);
}
const dir = "/etc/ssh/nooops_keys";
const emergDir = "/etc/ssh/nooops_emergency_keys";
const isLocked = Boolean(data.locked);
const validUser = /^[A-Za-z_][A-Za-z0-9._-]{0,31}$/;
const blockedUsers = new Set(["root", "administrator", "system", "guest", "__proto__", "constructor", "prototype"]);
const validKey = /^(?:expiry-time="[0-9]{14}Z?" )?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7e]{1,128})?$/;
const seenUsers = new Set();
const kicked = [];
if (fs.existsSync(emergDir)) {
  for (const entry of fs.readdirSync(emergDir)) {
    if (isLocked) {
      if (entry.startsWith(".") || entry.includes("..") || blockedUsers.has(entry.toLowerCase()) || !validUser.test(entry)) continue;
      const src = path.join(emergDir, entry);
      const dst = path.join(emergDir, ".locked." + entry);
      try {
        const st = fs.lstatSync(src);
        if (st.isFile()) {
          fs.renameSync(src, dst);
          fs.chmodSync(dst, 0o600);
          kicked.push(entry);
        }
      } catch {}
    } else if (entry.startsWith(".locked.")) {
      const userName = entry.slice(".locked.".length);
      if (userName.includes("..") || blockedUsers.has(userName.toLowerCase()) || !validUser.test(userName)) continue;
      const src = path.join(emergDir, entry);
      const dst = path.join(emergDir, userName);
      try {
        const st = fs.lstatSync(src);
        if (st.isFile() && !fs.existsSync(dst)) {
          fs.renameSync(src, dst);
          fs.chmodSync(dst, 0o644);
        }
      } catch {}
    }
  }
}
for (const [user, keys] of Object.entries(data.users)) {
  if (typeof user !== "string" || user.includes("..") || blockedUsers.has(user.toLowerCase()) || !validUser.test(user) || !Array.isArray(keys)) {
    continue;
  }
  seenUsers.add(user);
  const cleanKeys = [];
  for (const raw of keys) {
    if (typeof raw !== "string" || /[\\r\\n]/.test(raw)) continue;
    const line = raw.trim();
    if (validKey.test(line)) cleanKeys.push(line);
  }
  const dest = path.join(dir, user);
  const prevSet = new Set(
    fs.existsSync(dest) && !fs.lstatSync(dest).isSymbolicLink()
      ? fs.readFileSync(dest, "utf8").split(/\\r?\\n/).map((l) => l.trim()).filter(Boolean)
      : []
  );
  const nextSet = new Set(cleanKeys);
  let removed = false;
  for (const prev of prevSet) {
    if (!nextSet.has(prev)) { removed = true; break; }
  }
  const out = cleanKeys.length > 0 ? cleanKeys.join("\\n") + "\\n" : "";
  const tmp = path.join(dir, "." + user + ".tmp");
  fs.writeFileSync(tmp, out, "utf8");
  fs.chmodSync(tmp, 0o644);
  fs.renameSync(tmp, dest);
  if (removed) {
    kicked.push(user);
  }
}
for (const entry of fs.readdirSync(dir)) {
  if (entry.startsWith(".") || seenUsers.has(entry)) continue;
  const stalePath = path.join(dir, entry);
  try {
    const st = fs.lstatSync(stalePath);
    if (st.isFile() || st.isSymbolicLink()) {
      fs.unlinkSync(stalePath);
      const removed = true;
      if (removed && !entry.includes("..") && !blockedUsers.has(entry.toLowerCase()) && validUser.test(entry)) {
        kicked.push(entry);
      }
    }
  } catch {}
}
if (kicked.length > 0) process.stdout.write(kicked.join(" "));
' "$TMP_JSON" "$INITIAL_SYNC")"
fi

if [[ "\${NOOOPS_KICK_ON_REVOKE:-0}" == "1" && -n "$KICK_USERS" ]]; then
  for u in $KICK_USERS; do
    if [[ "$u" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ && "$u" != *".."* && "\${u,,}" != "root" ]]; then
      pkill -TERM -u "$u" -f "^sshd(-session)?:" 2>/dev/null || true
    fi
  done
fi
SYNCEOF
chmod 0755 /usr/local/bin/nooops-ssh-sync

# Run initial sync BEFORE writing sshd drop-in so Strict Mode never reloads sshd on a failed sync.
/usr/local/bin/nooops-ssh-sync --initial

if [[ "\${NOOOPS_SSH_STRICT}" == "1" ]]; then
  TOTAL_ACTIVE_KEYS=0
  for kd in /etc/ssh/nooops_keys /etc/ssh/nooops_emergency_keys; do
    if [[ -d "$kd" ]]; then
      for kf in "$kd"/*; do
        [[ -f "$kf" ]] || continue
        c="$(grep -Evc '^[[:space:]]*(#|$)' "$kf" 2>/dev/null || true)"
        TOTAL_ACTIVE_KEYS=$(( TOTAL_ACTIVE_KEYS + \${c:-0} ))
      done
    fi
  done
  if (( TOTAL_ACTIVE_KEYS == 0 )) && [[ -n "\${DETECTED_USER:-}" && "\${DETECTED_USER,,}" != "root" && "$DETECTED_USER" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ && "$DETECTED_USER" != *".."* ]]; then
    USER_HOME="$(awk -F: -v u="$DETECTED_USER" '$1==u {print $6; exit}' /etc/passwd || true)"
    if [[ -n "$USER_HOME" && ! -L "$USER_HOME" && -d "$USER_HOME/.ssh" && ! -L "$USER_HOME/.ssh" && -f "$USER_HOME/.ssh/authorized_keys" && ! -L "$USER_HOME/.ssh/authorized_keys" && -s "$USER_HOME/.ssh/authorized_keys" ]]; then
      SEED_OUT="/etc/ssh/nooops_emergency_keys/\${DETECTED_USER}"
      SEED_COUNT=0
      if command -v python3 >/dev/null 2>&1; then
        SEED_COUNT="$(python3 -c '
import os, re, sys
home, dst = sys.argv[1], sys.argv[2]
valid = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7e]{1,128})?$")
flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
fd_home = fd_ssh = fd_ak = None
try:
    fd_home = os.open(home, flags)
    fd_ssh = os.open(".ssh", flags, dir_fd=fd_home)
    fd_ak = os.open("authorized_keys", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=fd_ssh)
    with os.fdopen(fd_ak, "r", encoding="utf-8", errors="ignore") as fh:
        fd_ak = None
        lines = [l.strip() for l in fh.read(65536).splitlines() if valid.match(l.strip())]
    if lines:
        tmp = dst + ".tmp"
        with open(tmp, "w", encoding="utf-8") as out:
            out.write("\\n".join(lines) + "\\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dst)
    print(len(lines))
except Exception:
    print(0)
finally:
    for fd in (fd_ak, fd_ssh, fd_home):
        if fd is not None:
            try: os.close(fd)
            except OSError: pass
' "$USER_HOME" "$SEED_OUT")"
      fi
      if (( \${SEED_COUNT:-0} > 0 )); then
        echo "Notice: Strict Mode enabled with 0 active NoOops keys; seeded \${SEED_COUNT} validated key(s) from \${USER_HOME}/.ssh/authorized_keys into \${SEED_OUT} (quarantined automatically during Host Lockdown)."
      fi
    fi
  fi
fi

if [[ ! -d /run/sshd ]]; then
  install -d -m 0755 /run/sshd
fi

DROPIN_CONF="/etc/ssh/sshd_config.d/05-nooops-keys.conf"
LEGACY_CONF="/etc/ssh/sshd_config.d/20-nooops-keys.conf"
BACKUP_CONF=""
if [[ -f "$DROPIN_CONF" ]]; then
  BACKUP_CONF="$(mktemp /tmp/nooops-sshd-conf.XXXXXX)"
  cp -p "$DROPIN_CONF" "$BACKUP_CONF"
fi

if [[ "\${NOOOPS_SSH_STRICT}" == "1" ]]; then
  cat > "$DROPIN_CONF" <<'SSHDEOF'
# Strict mode: only NoOops-managed keys and dedicated offline emergency keys are accepted.
AuthorizedKeysFile /etc/ssh/nooops_keys/%u /etc/ssh/nooops_emergency_keys/%u
SSHDEOF
else
  cat > "$DROPIN_CONF" <<'SSHDEOF'
# Additive mode: local ~/.ssh/authorized_keys remain active alongside NoOops-managed keys.
AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/nooops_keys/%u
SSHDEOF
fi
chmod 0644 "$DROPIN_CONF"
rm -f "$LEGACY_CONF"

if ! sshd -t; then
  echo "Error: sshd -t validation failed; rolling back $DROPIN_CONF." >&2
  if [[ -n "$BACKUP_CONF" && -f "$BACKUP_CONF" ]]; then
    mv -f "$BACKUP_CONF" "$DROPIN_CONF"
  else
    rm -f "$DROPIN_CONF"
  fi
  exit 1
fi
# Verify OpenSSH effective configuration actually includes /etc/ssh/nooops_keys/%u (e.g. Arch Linux lacks default Include).
if ! sshd -T 2>/dev/null | grep -qi '^authorizedkeysfile .*/etc/ssh/nooops_keys/%u'; then
  MAIN_SSHD_CONF="/etc/ssh/sshd_config"
  if [[ -f "$MAIN_SSHD_CONF" ]]; then
    SSHD_BACKUP="$(mktemp /tmp/nooops-main-sshd.XXXXXX)"
    cp -p "$MAIN_SSHD_CONF" "$SSHD_BACKUP"
    {
      echo "Include /etc/ssh/sshd_config.d/*.conf"
      cat "$SSHD_BACKUP"
    } > "$MAIN_SSHD_CONF"
    chmod 0644 "$MAIN_SSHD_CONF"
    if ! sshd -t || ! sshd -T 2>/dev/null | grep -qi '^authorizedkeysfile .*/etc/ssh/nooops_keys/%u'; then
      echo "Error: Could not activate /etc/ssh/sshd_config.d/05-nooops-keys.conf in effective sshd config; rolling back." >&2
      mv -f "$SSHD_BACKUP" "$MAIN_SSHD_CONF"
      if [[ -n "$BACKUP_CONF" && -f "$BACKUP_CONF" ]]; then
        mv -f "$BACKUP_CONF" "$DROPIN_CONF"
      else
        rm -f "$DROPIN_CONF"
      fi
      exit 1
    fi
    rm -f "$SSHD_BACKUP"
  fi
fi
[[ -n "$BACKUP_CONF" ]] && rm -f "$BACKUP_CONF"

cat > /etc/systemd/system/nooops-ssh-sync.service <<'SVCEOF'
[Unit]
Description=Sync NoOops approved SSH public keys
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=20s
ExecStart=/usr/local/bin/nooops-ssh-sync
NoNewPrivileges=true
ProtectHome=read-only
SVCEOF
chmod 0644 /etc/systemd/system/nooops-ssh-sync.service

cat > /etc/systemd/system/nooops-ssh-sync.timer <<'TMREOF'
[Unit]
Description=Periodic NoOops SSH key sync (30s)

[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
TMREOF
chmod 0644 /etc/systemd/system/nooops-ssh-sync.timer

systemctl daemon-reload
systemctl enable --now nooops-ssh-sync.timer
if ! systemctl reload sshd 2>/dev/null && ! systemctl reload ssh 2>/dev/null; then
  if systemctl is-active --quiet sshd 2>/dev/null || systemctl is-active --quiet ssh 2>/dev/null; then
    echo "Error: Failed to reload active sshd/ssh systemd unit after config update." >&2
    exit 1
  fi
fi
if [[ "\${NOOOPS_SSH_STRICT}" == "1" ]]; then
  echo "NoOops SSH host sync installed in STRICT mode (kick-on-revoke=\${NOOOPS_KICK_ON_REVOKE})."
  echo "Tip: place an offline break-glass public key in /etc/ssh/nooops_emergency_keys/<user> if desired."
else
  echo "NoOops SSH host sync installed in ADDITIVE mode (kick-on-revoke=\${NOOOPS_KICK_ON_REVOKE})."
fi
`;
}
function sshHostWindowsInstallScript(origin) {
  const safeOrigin = normalizeSshAppOrigin(origin);
  return `$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Error "Run this script in an Administrator PowerShell window."
  exit 1
}

$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
function Write-Utf8NoBom([string]$Path, [string]$Content) {
  [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}
function Strip-ControlChars([string]$Value) {
  if ($null -eq $Value) { return '' }
  return ($Value -replace '[\\x00-\\x1F\\x7F-\\x9F]', '')
}

$NooopsUrl = if ($env:NOOOPS_URL) { $env:NOOOPS_URL.Trim().TrimEnd('/') } else { '${safeOrigin.replace(/'/g, "''")}' }
if ($NooopsUrl -notmatch '^https?://[A-Za-z0-9._:\\[\\]-]+$') {
  Write-Error "Invalid NOOOPS_URL (must be an http(s):// origin without path, quotes, or whitespace)."
  exit 1
}
if ($NooopsUrl.StartsWith('http://', [System.StringComparison]::OrdinalIgnoreCase)) {
  Write-Warning "NOOOPS_URL ($NooopsUrl) uses plain HTTP; SSH key sync and host token will traverse the network unencrypted unless tunnelled."
}
$HostToken = if ($env:NOOOPS_HOST_TOKEN) { $env:NOOOPS_HOST_TOKEN.Trim() } else { '' }
$StrictMode = if ($env:NOOOPS_SSH_STRICT -eq '1') { $true } else { $false }
$KickOnRevoke = if ($env:NOOOPS_KICK_ON_REVOKE -eq '1' -or ($StrictMode -and $env:NOOOPS_KICK_ON_REVOKE -ne '0')) { $true } else { $false }

$sshDataDir = Join-Path $env:ProgramData 'ssh'
if (-not (Test-Path $sshDataDir)) {
  Write-Error "OpenSSH Server data folder ($sshDataDir) not found. Install and start OpenSSH Server first."
  exit 1
}

if (-not $HostToken) {
  Write-Host "No NOOOPS_HOST_TOKEN set -> starting 1-command phone-approved host registration..." -ForegroundColor Cyan
  $pubPath = @(
    (Join-Path $sshDataDir 'ssh_host_ed25519_key.pub'),
    (Join-Path $sshDataDir 'ssh_host_ecdsa_key.pub'),
    (Join-Path $sshDataDir 'ssh_host_rsa_key.pub')
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1

  if (-not $pubPath) {
    Write-Error "Could not find an OpenSSH host public key in $sshDataDir. Start the sshd service once to generate host keys."
    exit 1
  }
  $hostPubKey = (Get-Content -Path $pubPath -TotalCount 1).Trim()
  $slug = ($env:COMPUTERNAME.ToLower() -replace '[^a-z0-9_-]', '-')
  $hostname = $env:COMPUTERNAME
  try {
    $ts = (tailscale status --json 2>$null | ConvertFrom-Json)
    if ($ts.Self.DNSName) { $hostname = $ts.Self.DNSName.TrimEnd('.') }
  } catch {}
  $curUser = $env:USERNAME
  $allowedUsers = @()
  if ($curUser -and $curUser.ToLower() -notin @('root', 'administrator', 'system', 'guest')) {
    $allowedUsers += $curUser
  }

  $payload = @{
    slug = $slug
    hostname = $hostname
    port = 22
    host_pubkey = $hostPubKey
    allowed_users = $allowedUsers
    os = "windows/$([Environment]::OSVersion.Version.ToString())"
  } | ConvertTo-Json -Compress

  $start = Invoke-RestMethod -Method Post -Uri "$NooopsUrl/api/ssh/host/enroll/start" -ContentType 'application/json' -Body $payload -MaximumRedirection 0
  $verifyUrl = Strip-ControlChars ([string]$start.verification_uri_complete)
  $userCode = Strip-ControlChars ([string]$start.user_code)
  $phrase = Strip-ControlChars ([string]$start.confirmation_phrase)
  $fingerprint = Strip-ControlChars ([string]$start.fingerprint)
  $deviceCode = Strip-ControlChars ([string]$start.device_code)

  if (-not $verifyUrl.StartsWith("$NooopsUrl/")) {
    Write-Error "Unexpected verification URL returned by server."
    exit 1
  }
  if ($deviceCode -notmatch '^[A-Za-z0-9_-]{16,200}$') {
    Write-Error "Invalid device_code returned by server."
    exit 1
  }

  Write-Host ""
  Write-Host "============================================================" -ForegroundColor Green
  Write-Host "  Approve this Windows SSH host on your phone or dashboard:"
  Write-Host "  URL:         $verifyUrl"
  Write-Host "  Code:        $userCode"
  Write-Host "  Phrase:      $phrase"
  Write-Host "  Host key:    $fingerprint"
  Write-Host "============================================================" -ForegroundColor Green
  Write-Host "Waiting for approval (you can edit alias, host, and users on screen)..."

  for ($i = 0; $i -lt 110; $i++) {
    Start-Sleep -Seconds 5
    $terminalError = $null
    try {
      $pollBody = @{ device_code = $deviceCode } | ConvertTo-Json -Compress
      $poll = Invoke-RestMethod -Method Post -Uri "$NooopsUrl/api/ssh/host/enroll/poll" -ContentType 'application/json' -Body $pollBody -MaximumRedirection 0
      if ($poll.status -eq 'approved' -and $poll.host_token) {
        $HostToken = (Strip-ControlChars ([string]$poll.host_token)).Trim()
        Write-Host "Approved! Installing Windows SSH key sync..." -ForegroundColor Green
        break
      }
      if ($poll.status -eq 'denied' -or $poll.status -eq 'expired') {
        $terminalError = "Host enrollment $($poll.status)."
      }
    } catch {
      $statusCode = $null
      if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
        $statusCode = [int]$_.Exception.Response.StatusCode
      }
      if ($statusCode -eq 403) {
        $terminalError = "Host enrollment denied (HTTP 403)."
      } elseif ($statusCode -eq 410 -or $statusCode -eq 404) {
        $terminalError = "Host enrollment expired (HTTP $statusCode)."
      }
    }
    if ($terminalError) {
      Write-Error $terminalError
      exit 1
    }
  }
  if (-not $HostToken) {
    Write-Error "Timed out waiting for host enrollment approval."
    exit 1
  }
}

if ($HostToken -notmatch '^nooops_host_[A-Za-z0-9_-]{16,128}$') {
  Write-Error "Invalid NOOOPS_HOST_TOKEN format."
  exit 1
}

$nooopsDir = Join-Path $env:ProgramData 'nooops'
$keysDir = Join-Path $sshDataDir 'nooops_keys'
$emergDir = Join-Path $sshDataDir 'nooops_emergency_keys'
New-Item -ItemType Directory -Force -Path $nooopsDir, $keysDir, $emergDir | Out-Null

# Lock down directory ownership and ACLs using well-known SIDs BEFORE writing secrets or SYSTEM scripts.
icacls $nooopsDir /setowner "*S-1-5-32-544" | Out-Null
icacls $nooopsDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
  Write-Error "Failed to harden ACLs on $nooopsDir."
  exit 1
}

foreach ($d in @($keysDir, $emergDir)) {
  icacls $d /setowner "*S-1-5-32-544" | Out-Null
  icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-11:(RX)" | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to harden ACLs on $d."
    exit 1
  }
}

$cfgPath = Join-Path $nooopsDir 'ssh-host.json'
$cfgJson = @{
  url = $NooopsUrl
  token = $HostToken
  strict = $StrictMode
  kick_on_revoke = $KickOnRevoke
} | ConvertTo-Json
Write-Utf8NoBom $cfgPath $cfgJson
icacls $cfgPath /setowner "*S-1-5-32-544" | Out-Null
icacls $cfgPath /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

$syncScriptPath = Join-Path $nooopsDir 'nooops-ssh-sync.ps1'
$syncScriptContent = @'
param([switch]$Initial)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

try {
  $cfgRaw = [System.IO.File]::ReadAllText("$env:ProgramData\\nooops\\ssh-host.json", [System.Text.Encoding]::UTF8)
  $cfg = $cfgRaw | ConvertFrom-Json
  $baseUrl = ([string]$cfg.url).Trim().TrimEnd('/')
  $token = ([string]$cfg.token).Trim()
  if ($baseUrl -notmatch '^https?://[A-Za-z0-9._:\\[\\]-]+$' -or $token -notmatch '^nooops_host_[A-Za-z0-9_-]{16,128}$') {
    throw "Invalid url or token in ssh-host.json"
  }
  $headers = @{ Authorization = "Bearer $token" }
  $resp = Invoke-RestMethod -Method Get -Uri "$baseUrl/api/ssh/host/authorized-keys" -Headers $headers -TimeoutSec 8 -MaximumRedirection 0
  if ($null -eq $resp -or $null -eq $resp.users) {
    throw "Malformed authorized-keys response"
  }
} catch {
  $statusCode = $null
  if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
    $statusCode = [int]$_.Exception.Response.StatusCode
  }
  if ($statusCode -eq 401 -or $statusCode -eq 403) {
    Get-ChildItem -LiteralPath "$env:ProgramData\\ssh\\nooops_keys" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  }
  if ($Initial) {
    Write-Error $_
    exit 1
  }
  exit 0
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$keysDir = "$env:ProgramData\\ssh\\nooops_keys"
$emergDir = "$env:ProgramData\\ssh\\nooops_emergency_keys"
$keysRoot = [System.IO.Path]::GetFullPath($keysDir).TrimEnd('\\') + '\\'
$blockedUsers = @(
  'root','administrator','system','guest','__proto__','constructor','prototype',
  'con','prn','aux','nul',
  'com1','com2','com3','com4','com5','com6','com7','com8','com9',
  'lpt1','lpt2','lpt3','lpt4','lpt5','lpt6','lpt7','lpt8','lpt9'
)
$keyRegex = '^(?:expiry-time="[0-9]{14}Z?" )?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+={0,2}( [\\x21-\\x7E]{1,128})?$'
$seenUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$kickedUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

if (Test-Path -LiteralPath $emergDir) {
  if ($resp.locked -eq $true) {
    Get-ChildItem -LiteralPath $emergDir -File -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.StartsWith('.') } | ForEach-Object {
      $dst = Join-Path $emergDir ('.locked.' + $_.Name)
      Move-Item -LiteralPath $_.FullName -Destination $dst -Force -ErrorAction SilentlyContinue
      [void]$kickedUsers.Add($_.Name)
    }
  } else {
    Get-ChildItem -LiteralPath $emergDir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name.StartsWith('.locked.') } | ForEach-Object {
      $orig = $_.Name.Substring('.locked.'.Length)
      $dst = Join-Path $emergDir $orig
      if (-not (Test-Path -LiteralPath $dst)) {
        Move-Item -LiteralPath $_.FullName -Destination $dst -Force -ErrorAction SilentlyContinue
      }
    }
  }
}

foreach ($prop in $resp.users.PSObject.Properties) {
  $u = [string]$prop.Name
  if ($u -notcmatch '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' -or $u.Contains('..') -or ($u.ToLowerInvariant() -in $blockedUsers)) {
    continue
  }
  $dest = [System.IO.Path]::GetFullPath((Join-Path $keysDir $u))
  if (-not $dest.StartsWith($keysRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    continue
  }
  [void]$seenUsers.Add($u)

  $prev = if (Test-Path -LiteralPath $dest) {
    @([System.IO.File]::ReadAllLines($dest, [System.Text.Encoding]::UTF8) | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  } else {
    @()
  }

  $next = @()
  if ($prop.Value -is [System.Collections.IEnumerable] -and -not ($prop.Value -is [string])) {
    foreach ($rawLine in $prop.Value) {
      if ($rawLine -is [string] -and $rawLine -notmatch '[\\r\\n]') {
        $trimmed = $rawLine.Trim()
        if ($trimmed -cmatch $keyRegex) {
          $next += $trimmed
        }
      }
    }
  }

  foreach ($p in $prev) {
    if ($next -notcontains $p) {
      [void]$kickedUsers.Add($u)
      break
    }
  }

  $tmp = [System.IO.Path]::GetFullPath((Join-Path $keysDir ".$u.tmp"))
  if (-not $tmp.StartsWith($keysRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    continue
  }
  $outText = if ($next.Count -gt 0) { ($next -join "\`r\`n") + "\`r\`n" } else { '' }
  [System.IO.File]::WriteAllText($tmp, $outText, $utf8NoBom)

  $grants = @("*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
  try {
    $ntAcct = New-Object System.Security.Principal.NTAccount($u)
    $sidObj = $ntAcct.Translate([System.Security.Principal.SecurityIdentifier])
    if ($sidObj -and $sidObj.Value -match '^S-1-5-[0-9-]+$') {
      $grants += "*$($sidObj.Value):(R)"
    }
  } catch {}

  icacls $tmp /setowner "*S-1-5-32-544" | Out-Null
  & icacls $tmp /inheritance:r /grant:r @grants | Out-Null
  Move-Item -LiteralPath $tmp -Destination $dest -Force
}

Get-ChildItem -LiteralPath $keysDir -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Name.StartsWith('.')) { return }
  $full = [System.IO.Path]::GetFullPath($_.FullName)
  if (-not $full.StartsWith($keysRoot, [System.StringComparison]::OrdinalIgnoreCase)) { return }
  if (-not $seenUsers.Contains($_.Name)) {
    Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($_.Name -cmatch '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' -and -not $_.Name.Contains('..') -and ($_.Name.ToLowerInvariant() -notin $blockedUsers)) {
      [void]$kickedUsers.Add($_.Name)
    }
  }
}

if ($kickedUsers.Count -gt 0 -and $cfg.kick_on_revoke -eq $true) {
  $svc = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
  if ($svc -and $svc.ProcessId -gt 0) {
    $listenerPid = [int]$svc.ProcessId
    Get-CimInstance Win32_Process -Filter "Name='sshd.exe' OR Name='sshd-session.exe'" -ErrorAction SilentlyContinue |
      Where-Object { [int]$_.ProcessId -ne $listenerPid } |
      ForEach-Object {
        $ownerInfo = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($ownerInfo -and $ownerInfo.User -and $kickedUsers.Contains([string]$ownerInfo.User)) {
          Stop-Process -Id ([int]$_.ProcessId) -Force -ErrorAction SilentlyContinue
        }
      }
  }
}
'@
Write-Utf8NoBom $syncScriptPath $syncScriptContent
icacls $syncScriptPath /setowner "*S-1-5-32-544" | Out-Null
icacls $syncScriptPath /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

# Verify initial sync succeeds BEFORE editing sshd_config.
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $syncScriptPath -Initial
if ($LASTEXITCODE -ne 0) {
  Write-Error "Initial SSH key sync failed; sshd_config was not modified."
  exit 1
}

if ($StrictMode) {
  $activeKeyLines = 0
  foreach ($kd in @($keysDir, $emergDir)) {
    Get-ChildItem -LiteralPath $kd -File -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.StartsWith('.') } | ForEach-Object {
      $lines = @([System.IO.File]::ReadAllLines($_.FullName, [System.Text.Encoding]::UTF8) | Where-Object { $_.Trim() -ne '' -and -not $_.TrimStart().StartsWith('#') })
      $activeKeyLines += $lines.Count
    }
  }
  if ($activeKeyLines -eq 0) {
    Write-Error "Refusing to enable Strict Mode with 0 active keys in $keysDir and $emergDir. Approve at least one SSH key or place an offline break-glass key in $emergDir first."
    exit 1
  }
}

$sshdExe = @(
  (Join-Path $env:SystemRoot 'System32\\OpenSSH\\sshd.exe'),
  (Join-Path $env:ProgramFiles 'OpenSSH\\sshd.exe'),
  (Join-Path $env:ProgramFiles 'OpenSSH-Win64\\sshd.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $sshdExe) {
  $cmd = Get-Command sshd.exe -ErrorAction SilentlyContinue
  if ($cmd) { $sshdExe = $cmd.Source }
}
if (-not $sshdExe) {
  Write-Error "Could not locate sshd.exe to validate sshd_config."
  exit 1
}

$sshdCfg = Join-Path $sshDataDir 'sshd_config'
$sshdBackup = Join-Path $sshDataDir 'sshd_config.nooops.bak'
Copy-Item -LiteralPath $sshdCfg -Destination $sshdBackup -Force

$sshdText = [System.IO.File]::ReadAllText($sshdCfg, [System.Text.Encoding]::UTF8)
if ($sshdText.StartsWith([string][char]0xFEFF)) {
  $sshdText = $sshdText.Substring(1)
}
$sshdText = [regex]::Replace($sshdText, '(?ms)^[ \\t]*# nooops:start\\r?\\n.*?^[ \\t]*# nooops:end[ \\t]*\\r?\\n?', '')
$sshdText = [regex]::Replace($sshdText, '(?ms)^[ \\t]*# nooops-admin:start\\r?\\n.*?^[ \\t]*# nooops-admin:end[ \\t]*\\r?\\n?', '')

$globalAuthLine = if ($StrictMode) {
  "AuthorizedKeysFile __PROGRAMDATA__/ssh/nooops_keys/%u __PROGRAMDATA__/ssh/nooops_emergency_keys/%u"
} else {
  "AuthorizedKeysFile .ssh/authorized_keys __PROGRAMDATA__/ssh/nooops_keys/%u"
}
$globalBlock = "# nooops:start\`r\`n$globalAuthLine\`r\`n# nooops:end\`r\`n\`r\`n"
$sshdText = $globalBlock + $sshdText.TrimStart()

$adminAuthLine = if ($StrictMode) {
  "       AuthorizedKeysFile __PROGRAMDATA__/ssh/nooops_keys/%u __PROGRAMDATA__/ssh/nooops_emergency_keys/%u"
} else {
  "       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys __PROGRAMDATA__/ssh/nooops_keys/%u"
}
$adminBlock = "       # nooops-admin:start\`r\`n$adminAuthLine\`r\`n       # nooops-admin:end\`r\`n"
if ($sshdText -match '(?im)^[ \\t]*Match[ \\t]+Group[ \\t]+administrators\\b') {
  $sshdText = [regex]::Replace(
    $sshdText,
    '(?im)^([ \\t]*Match[ \\t]+Group[ \\t]+administrators[^\\r\\n]*\\r?\\n)',
    [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $m.Groups[1].Value + $adminBlock }
  )
}

$sshdTmp = Join-Path $sshDataDir 'sshd_config.nooops.tmp'
Write-Utf8NoBom $sshdTmp $sshdText
icacls $sshdTmp /setowner "*S-1-5-32-544" | Out-Null
icacls $sshdTmp /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

& $sshdExe -t -f $sshdTmp
if ($LASTEXITCODE -ne 0) {
  Remove-Item -LiteralPath $sshdTmp -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $sshdBackup -Force -ErrorAction SilentlyContinue
  Write-Error "sshd.exe -t rejected the generated sshd_config; existing config was not modified."
  exit 1
}

Move-Item -LiteralPath $sshdTmp -Destination $sshdCfg -Force
& $sshdExe -t
if ($LASTEXITCODE -ne 0) {
  Copy-Item -LiteralPath $sshdBackup -Destination $sshdCfg -Force
  Remove-Item -LiteralPath $sshdBackup -Force -ErrorAction SilentlyContinue
  Write-Error "sshd.exe -t failed after updating sshd_config; rolled back to backup."
  exit 1
}

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File \`"$syncScriptPath\`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'NoOopsSshSync' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

Restart-Service sshd -ErrorAction Stop
$sshdSvc = Get-Service -Name sshd -ErrorAction Stop
if ($sshdSvc.Status -ne 'Running') {
  Copy-Item -LiteralPath $sshdBackup -Destination $sshdCfg -Force
  Start-Service sshd -ErrorAction SilentlyContinue
  Write-Error "sshd service failed to reach Running state; rolled back sshd_config."
  exit 1
}
Remove-Item -LiteralPath $sshdBackup -Force -ErrorAction SilentlyContinue
Write-Host "NoOops Windows SSH host sync installed and active (strict=$StrictMode, kick=$KickOnRevoke)." -ForegroundColor Green
`;
}

// src/keychain.ts
import { execFileSync } from "node:child_process";
import * as crypto2 from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
var SERVICE = "nooops-device-token";
var ACCOUNT = "nooops";
var DPAPI_FILE = "token.dpapi";
var ENCRYPTED_TOKEN_FILE = "token.enc";
var EXEC_TIMEOUT_MS = 3e3;
var CRED_ENVELOPE_PREFIX = "nooops-cred-v1:";
var ENCRYPTED_AAD = Buffer.from("nooops-token-enc-v1", "utf8");
var DEFAULT_SCRYPT_PARAMS = {
  N: 131072,
  r: 8,
  p: 1
};
var STRICT_URL_HOST_RE2 = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;
function normalizeTrustedServerUrl(raw) {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Server URL cannot be empty.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid server URL: "${raw}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Server URL must not contain query parameters or fragments.");
  }
  const host = parsed.hostname.toLowerCase();
  if (!STRICT_URL_HOST_RE2.test(host)) {
    throw new Error(`Invalid server URL hostname: "${raw}"`);
  }
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`Insecure server URL "${raw}". HTTPS is required (except for localhost).`);
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath && cleanPath !== "") {
    throw new Error(`Server URL must be an origin without a path: "${raw}"`);
  }
  return parsed.origin;
}
function encodeCredentialPayload(payload) {
  const normalized = {
    version: 1,
    serverUrl: normalizeTrustedServerUrl(payload.serverUrl),
    deviceId: payload.deviceId,
    deviceToken: payload.deviceToken
  };
  return `${CRED_ENVELOPE_PREFIX}${JSON.stringify(normalized)}`;
}
function decodeCredentialPayload(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith(CRED_ENVELOPE_PREFIX)) {
    const jsonPart = trimmed.slice(CRED_ENVELOPE_PREFIX.length);
    let parsed;
    try {
      parsed = JSON.parse(jsonPart);
    } catch {
      throw new Error("Stored credential payload is corrupted.");
    }
    if (parsed.version !== 1 || typeof parsed.serverUrl !== "string" || typeof parsed.deviceId !== "string" || typeof parsed.deviceToken !== "string" || !parsed.deviceToken) {
      throw new Error("Stored credential payload is malformed.");
    }
    return {
      deviceToken: parsed.deviceToken,
      boundServerUrl: normalizeTrustedServerUrl(parsed.serverUrl),
      boundDeviceId: parsed.deviceId,
      legacyUnbound: false
    };
  }
  if (!trimmed) {
    throw new Error("Stored credential is empty.");
  }
  return {
    deviceToken: trimmed,
    boundServerUrl: null,
    boundDeviceId: null,
    legacyUnbound: true
  };
}
function verifyTrustedServerBinding(credential, sessionUrl, sessionDeviceId) {
  const normalizedSessionUrl = normalizeTrustedServerUrl(sessionUrl);
  if (credential.boundServerUrl && credential.boundServerUrl !== normalizedSessionUrl) {
    throw new Error(
      `Trusted server mismatch: session.json points to "${normalizedSessionUrl}", but your stored credential is bound to "${credential.boundServerUrl}". Changing the server requires explicit re-pairing with \`nooops connect --url ${normalizedSessionUrl}\`.`
    );
  }
  if (credential.boundDeviceId && sessionDeviceId && credential.boundDeviceId !== sessionDeviceId) {
    throw new Error(
      "Device identity mismatch between session.json and protected credential storage. Re-pair this device with `nooops connect`."
    );
  }
}
function redactSecret(text, secret) {
  if (!secret) return text;
  return text.split(secret).join("[REDACTED]");
}
var MACOS_SECURITY_BIN = "/usr/bin/security";
function linuxSecretToolBin() {
  return fs.existsSync("/usr/bin/secret-tool") ? "/usr/bin/secret-tool" : "/bin/secret-tool";
}
function windowsPowershellBin() {
  const rawRoot = process.env.SystemRoot ?? "";
  const safeRoot = /^[A-Za-z]:\\Windows$/i.test(rawRoot) ? rawRoot : "C:\\Windows";
  return path.join(safeRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}
var osKeychainAdapter = {
  storeRaw(value, sessionDir) {
    if (!value) return false;
    try {
      if (process.platform === "darwin") {
        if (/[\r\n\0]/.test(value)) return false;
        const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
        execFileSync(
          MACOS_SECURITY_BIN,
          ["-i"],
          {
            input: `add-generic-password -U -a "${ACCOUNT}" -s "${SERVICE}" -w "${escaped}"
`,
            stdio: ["pipe", "ignore", "ignore"],
            timeout: EXEC_TIMEOUT_MS
          }
        );
        return true;
      }
      if (process.platform === "linux") {
        execFileSync(
          linuxSecretToolBin(),
          ["store", "--label=NoOops Device Token", "service", SERVICE, "account", ACCOUNT],
          { input: value, stdio: ["pipe", "ignore", "ignore"], timeout: EXEC_TIMEOUT_MS }
        );
        return true;
      }
      if (process.platform === "win32") {
        fs.mkdirSync(sessionDir, { recursive: true, mode: 448 });
        const encrypted = execFileSync(
          windowsPowershellBin(),
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$raw = [Console]::In.ReadToEnd(); $sec = ConvertTo-SecureString -String $raw -AsPlainText -Force; ConvertFrom-SecureString -SecureString $sec"
          ],
          { input: value, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS }
        ).trim();
        if (!encrypted) return false;
        const target = path.join(sessionDir, DPAPI_FILE);
        const tmp = `${target}.tmp.${process.pid}.${crypto2.randomBytes(6).toString("hex")}`;
        try {
          fs.writeFileSync(tmp, encrypted, { mode: 384 });
          fs.renameSync(tmp, target);
          return true;
        } finally {
          try {
            if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
          } catch {
          }
        }
      }
    } catch {
      return false;
    }
    return false;
  },
  loadRaw(sessionDir) {
    try {
      if (process.platform === "darwin") {
        const out = execFileSync(
          MACOS_SECURITY_BIN,
          ["find-generic-password", "-a", ACCOUNT, "-s", SERVICE, "-w"],
          { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS }
        ).trim();
        return out || null;
      }
      if (process.platform === "linux") {
        const out = execFileSync(
          linuxSecretToolBin(),
          ["lookup", "service", SERVICE, "account", ACCOUNT],
          { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS }
        ).trim();
        return out || null;
      }
      if (process.platform === "win32") {
        const dpapiPath = path.join(sessionDir, DPAPI_FILE);
        if (!fs.existsSync(dpapiPath)) return null;
        const encrypted = fs.readFileSync(dpapiPath, "utf8").trim();
        if (!encrypted) return null;
        const out = execFileSync(
          windowsPowershellBin(),
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$enc = [Console]::In.ReadToEnd(); $sec = ConvertTo-SecureString -String $enc; $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec); try { [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }"
          ],
          { input: encrypted, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS }
        ).trim();
        return out || null;
      }
    } catch {
      return null;
    }
    return null;
  },
  deleteRaw(sessionDir) {
    try {
      if (process.platform === "darwin") {
        execFileSync(
          MACOS_SECURITY_BIN,
          ["delete-generic-password", "-a", ACCOUNT, "-s", SERVICE],
          { stdio: "ignore", timeout: EXEC_TIMEOUT_MS }
        );
      } else if (process.platform === "linux") {
        execFileSync(
          linuxSecretToolBin(),
          ["clear", "service", SERVICE, "account", ACCOUNT],
          { stdio: "ignore", timeout: EXEC_TIMEOUT_MS }
        );
      } else if (process.platform === "win32") {
        const dpapiPath = path.join(sessionDir, DPAPI_FILE);
        if (fs.existsSync(dpapiPath)) fs.unlinkSync(dpapiPath);
      }
    } catch {
    }
  }
};
function storeCredentialInKeychain(payload, sessionDir, adapter = osKeychainAdapter) {
  const encoded = encodeCredentialPayload(payload);
  if (!adapter.storeRaw(encoded, sessionDir)) {
    return false;
  }
  const readBack = adapter.loadRaw(sessionDir);
  if (!readBack) {
    return false;
  }
  try {
    const decoded = decodeCredentialPayload(readBack);
    return decoded.deviceToken === payload.deviceToken && decoded.boundServerUrl === normalizeTrustedServerUrl(payload.serverUrl) && decoded.boundDeviceId === payload.deviceId;
  } catch {
    return false;
  }
}
function loadCredentialFromKeychain(sessionDir, adapter = osKeychainAdapter) {
  const raw = adapter.loadRaw(sessionDir);
  if (!raw) return null;
  return decodeCredentialPayload(raw);
}
function deleteTokenFromKeychain(sessionDir, adapter = osKeychainAdapter) {
  adapter.deleteRaw(sessionDir);
}
function encryptedTokenPath(sessionDir) {
  return path.join(sessionDir, ENCRYPTED_TOKEN_FILE);
}
function deleteEncryptedTokenFile(sessionDir) {
  const filePath = encryptedTokenPath(sessionDir);
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
  }
}
function encryptCredentialWithPassphrase(payload, passphrase, scryptParams = DEFAULT_SCRYPT_PARAMS) {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Passphrase must be at least 8 characters.");
  }
  const salt = crypto2.randomBytes(16);
  const iv = crypto2.randomBytes(12);
  const maxmem = Math.max(256 * 1024 * 1024, 256 * scryptParams.N * scryptParams.r);
  const key = crypto2.scryptSync(passphrase, salt, 32, {
    N: scryptParams.N,
    r: scryptParams.r,
    p: scryptParams.p,
    maxmem
  });
  const cipher = crypto2.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(ENCRYPTED_AAD);
  const plaintext = Buffer.from(encodeCredentialPayload(payload), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);
  return {
    format: "nooops-token-v1",
    kdf: "scrypt",
    scrypt: { N: scryptParams.N, r: scryptParams.r, p: scryptParams.p },
    salt_b64: salt.toString("base64"),
    iv_b64: iv.toString("base64"),
    tag_b64: tag.toString("base64"),
    ciphertext_b64: ciphertext.toString("base64")
  };
}
function decryptCredentialWithPassphrase(bundle, passphrase) {
  if (bundle.format !== "nooops-token-v1" || bundle.kdf !== "scrypt" || !bundle.scrypt) {
    throw new Error("Unsupported encrypted token file format.");
  }
  if (typeof bundle.salt_b64 !== "string" || typeof bundle.iv_b64 !== "string" || typeof bundle.tag_b64 !== "string" || typeof bundle.ciphertext_b64 !== "string") {
    throw new Error("Malformed encrypted token file fields.");
  }
  const salt = Buffer.from(bundle.salt_b64, "base64");
  const iv = Buffer.from(bundle.iv_b64, "base64");
  const tag = Buffer.from(bundle.tag_b64, "base64");
  const ciphertext = Buffer.from(bundle.ciphertext_b64, "base64");
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) {
    throw new Error("Invalid cryptographic parameters in encrypted token file.");
  }
  const { N, r, p } = bundle.scrypt;
  if (!Number.isInteger(N) || N < 1024 || N > 1048576 || (N & N - 1) !== 0 || !Number.isInteger(r) || r < 1 || r > 16 || !Number.isInteger(p) || p < 1 || p > 8) {
    throw new Error("Invalid scrypt parameters in encrypted token file.");
  }
  const maxmem = Math.min(512 * 1024 * 1024, Math.max(256 * 1024 * 1024, 256 * N * r));
  const key = crypto2.scryptSync(passphrase, salt, 32, { N, r, p, maxmem });
  try {
    const decipher = crypto2.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(ENCRYPTED_AAD);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    return decodeCredentialPayload(plaintext);
  } catch {
    throw new Error("Failed to decrypt token file. Check your passphrase or ensure token.enc was not modified.");
  } finally {
    key.fill(0);
  }
}
function storeEncryptedCredential(payload, passphrase, sessionDir, scryptParams = DEFAULT_SCRYPT_PARAMS) {
  fs.mkdirSync(sessionDir, { recursive: true, mode: 448 });
  const bundle = encryptCredentialWithPassphrase(payload, passphrase, scryptParams);
  const target = encryptedTokenPath(sessionDir);
  const tmp = `${target}.tmp.${process.pid}.${crypto2.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(bundle, null, 2), { mode: 384 });
    fs.renameSync(tmp, target);
    const verified = loadEncryptedCredential(passphrase, sessionDir);
    if (verified.deviceToken !== payload.deviceToken || verified.boundServerUrl !== normalizeTrustedServerUrl(payload.serverUrl) || verified.boundDeviceId !== payload.deviceId) {
      throw new Error("Encrypted token verification failed after write.");
    }
    return target;
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
    }
    throw err;
  }
}
function loadEncryptedCredential(passphrase, sessionDir) {
  const target = encryptedTokenPath(sessionDir);
  if (!fs.existsSync(target)) {
    throw new Error(`Encrypted token file missing at ${target}. Run \`nooops connect\` to re-pair.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(target, "utf8"));
  } catch {
    throw new Error(`Encrypted token file at ${target} is unreadable.`);
  }
  return decryptCredentialWithPassphrase(parsed, passphrase);
}
function loadTokenFromEnv(env = process.env) {
  const raw = env.NOOOPS_DEVICE_TOKEN?.trim();
  return raw ? raw : null;
}
function describeProtectionLevel(storage, opts) {
  if (storage === "env") {
    return "Environment variable (NOOOPS_DEVICE_TOKEN - less secure, container/automation fallback; not saved to disk)";
  }
  if (storage === "systemd-daemon") {
    if (opts.daemonProtectionMode === "systemd-tpm2") {
      return "nooopsd service (systemd-creds TPM2, server-bound, user-isolated)";
    }
    if (opts.daemonProtectionMode === "systemd-host-key") {
      return "nooopsd service (systemd-creds host key - full disk backups may include host key, user-isolated)";
    }
    return `nooopsd service (${opts.daemonProtectionMode ?? "isolated daemon"}, server-bound)`;
  }
  if (storage === "keychain") {
    const base = process.platform === "win32" ? "Windows account encryption (DPAPI)" : process.platform === "linux" ? "OS Keychain (secret-tool)" : "OS Keychain";
    const note = "protects token at rest on disk; same-user process isolation requires nooopsd";
    return opts.legacyUnbound ? `${base} (legacy unbound format - run \`nooops migrate\` to bind trusted server; ${note})` : `${base} (server-bound, ${note})`;
  }
  if (storage === "passphrase-file") {
    return `Passphrase-encrypted file (${encryptedTokenPath(opts.sessionDir)}, server-bound, at-rest protection; same-user process isolation requires nooopsd)`;
  }
  return `Legacy unencrypted file (${opts.sessionFile}) - run \`nooops migrate\` to protect your token`;
}

// src/daemon-client.ts
import * as crypto3 from "node:crypto";
import * as fs2 from "node:fs";
import * as net from "node:net";
import * as path2 from "node:path";
var DEFAULT_DAEMON_SOCKET = "/run/nooops/nooopsd.sock";
var DEFAULT_DAEMON_PUBKEY_PATH = "/etc/nooops/daemon-id.pub";
var DEFAULT_DAEMON_ADMIN_TOKEN_PATH = "/etc/nooops/admin.token";
var DEFAULT_DAEMON_USERS_DIR = "/etc/nooops/users";
var MAX_DAEMON_RESP_BYTES = 16 * 1024 * 1024;
function defaultDaemonPaths(opts) {
  let uid = opts?.uid ?? (typeof process.getuid === "function" ? process.getuid() : void 0);
  if (uid === 0) {
    const sudoUid = (opts?.env ?? process.env).SUDO_UID;
    if (sudoUid && /^[1-9][0-9]*$/.test(sudoUid)) uid = Number(sudoUid);
  }
  if (uid !== void 0 && uid > 0) {
    const userDir = path2.join(opts?.usersDir ?? DEFAULT_DAEMON_USERS_DIR, String(uid));
    if (fs2.lstatSync(userDir, { throwIfNoEntry: false })) {
      return {
        socketPath: `/run/nooops-u${uid}/nooopsd.sock`,
        publicKeyPath: path2.join(userDir, "daemon-id.pub"),
        adminTokenPath: path2.join(userDir, "admin.token")
      };
    }
  }
  return {
    socketPath: DEFAULT_DAEMON_SOCKET,
    publicKeyPath: DEFAULT_DAEMON_PUBKEY_PATH,
    adminTokenPath: DEFAULT_DAEMON_ADMIN_TOKEN_PATH
  };
}
function resolveDaemonSocketPath(env = process.env, explicitSocketPath) {
  if (explicitSocketPath !== void 0) {
    return explicitSocketPath ? explicitSocketPath : null;
  }
  if (env.NOOOPS_DISABLE_DAEMON === "1") return null;
  const fromEnv = env.NOOOPS_SOCKET_PATH?.trim();
  if (fromEnv) return fromEnv;
  return defaultDaemonPaths({ env }).socketPath;
}
function lookupNooopsPasswdEntry(passwdPath = "/etc/passwd") {
  try {
    if (!fs2.existsSync(passwdPath)) return null;
    const raw = fs2.readFileSync(passwdPath, "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const parts = trimmed.split(":");
      if (parts[0] === "nooops" && parts.length >= 4) {
        const uid = Number(parts[2]);
        const gid = Number(parts[3]);
        if (Number.isInteger(uid) && uid >= 0) {
          return { uid, gid: Number.isInteger(gid) && gid >= 0 ? gid : -1 };
        }
      }
    }
  } catch {
    return null;
  }
  return null;
}
function lookupAllowedSocketGroupGids(myUid, nooopsPasswdGid, groupPath = "/etc/group") {
  const allowed = /* @__PURE__ */ new Set([0]);
  if (nooopsPasswdGid !== null && nooopsPasswdGid >= 0) {
    allowed.add(nooopsPasswdGid);
  }
  const clientGroupName = myUid !== void 0 ? `nooops-u${myUid}` : null;
  try {
    if (fs2.existsSync(groupPath)) {
      const raw = fs2.readFileSync(groupPath, "utf8");
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const parts = trimmed.split(":");
        if (parts.length < 3) continue;
        const name = parts[0];
        if (name === "nooops" || clientGroupName !== null && name === clientGroupName) {
          const gid = Number(parts[2]);
          if (Number.isInteger(gid) && gid >= 0) {
            allowed.add(gid);
          }
        }
      }
    }
  } catch {
  }
  return allowed;
}
function verifyDaemonSocketSafety(socketPath, opts) {
  if (process.platform === "win32") return;
  const sockStat = fs2.lstatSync(socketPath);
  if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
    throw new Error(`Refusing to connect to non-socket daemon path: ${socketPath}`);
  }
  if ((sockStat.mode & 2) !== 0) {
    throw new Error(`Refusing to connect to world-writable daemon socket: ${socketPath}`);
  }
  const dirPath = path2.dirname(socketPath);
  const dirStat = fs2.lstatSync(dirPath);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Refusing to connect to daemon socket in invalid directory: ${dirPath}`);
  }
  if ((dirStat.mode & 2) !== 0) {
    throw new Error(`Refusing to connect to daemon socket in world-writable directory: ${dirPath}`);
  }
  const myUid = opts?.myUid !== void 0 ? opts.myUid : typeof process.getuid === "function" ? process.getuid() : void 0;
  const defaultSockets = opts?.expectedDefaultSocket ? [opts.expectedDefaultSocket] : [DEFAULT_DAEMON_SOCKET, defaultDaemonPaths().socketPath];
  if (defaultSockets.some((candidate) => path2.resolve(candidate) === path2.resolve(socketPath))) {
    if (dirStat.uid !== 0) {
      throw new Error(
        `Refusing to connect to default daemon socket in non-root directory (uid=${dirStat.uid}): ${dirPath}`
      );
    }
    if (myUid !== void 0 && myUid !== 0 && sockStat.uid === myUid) {
      throw new Error(`Refusing to connect to default daemon socket owned by unprivileged caller: ${socketPath}`);
    }
    const nooopsUser = lookupNooopsPasswdEntry(opts?.passwdPath);
    if (nooopsUser !== null) {
      if (sockStat.uid !== 0 && sockStat.uid !== nooopsUser.uid) {
        throw new Error(
          `Refusing to connect to default daemon socket with unexpected owner uid=${sockStat.uid} (expected root or nooops=${nooopsUser.uid}): ${socketPath}`
        );
      }
    } else if (sockStat.uid !== 0) {
      throw new Error(
        `Refusing to connect to default daemon socket with non-root owner uid=${sockStat.uid} (system user "nooops" not found): ${socketPath}`
      );
    }
    if ((dirStat.mode & 16) !== 0) {
      const allowedGids = lookupAllowedSocketGroupGids(myUid, nooopsUser?.gid ?? null, opts?.groupPath);
      if (!allowedGids.has(dirStat.gid)) {
        throw new Error(
          `Refusing to connect to default daemon socket in group-writable directory with untrusted group (gid=${dirStat.gid}): ${dirPath}`
        );
      }
    }
  }
}
var CALL_TIMEOUT_MS = 7e4;
var SLOW_CALL_OPS = /* @__PURE__ */ new Set(["call", "sign_openface"]);
function daemonTimeoutMessage(op) {
  if (SLOW_CALL_OPS.has(op)) {
    return "NoOops did not answer in time. The request may be waiting for the account owner's approval. Do not try another route. Ask the user, then retry this exact same request.";
  }
  return `Timed out waiting for nooopsd (${op}).`;
}
function sendRawDaemonRpc(socketPath, op, params, timeoutMs) {
  const id = crypto3.randomUUID();
  return new Promise((resolve5, reject) => {
    const socket = net.createConnection(socketPath);
    let buffer = "";
    let bufferedBytes = 0;
    let settled = false;
    const finish = (fn) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      fn();
    };
    const timer = setTimeout(() => {
      finish(() => reject(new Error(daemonTimeoutMessage(op))));
    }, timeoutMs);
    socket.setEncoding("utf8");
    socket.on("connect", () => {
      socket.write(`${JSON.stringify({ id, op, params })}
`);
    });
    socket.on("data", (chunk) => {
      bufferedBytes += Buffer.byteLength(chunk, "utf8");
      if (bufferedBytes > MAX_DAEMON_RESP_BYTES) {
        finish(() => reject(new Error("nooopsd response exceeded maximum allowed size.")));
        return;
      }
      buffer += chunk;
      const idx = buffer.indexOf("\n");
      if (idx === -1) return;
      const line = buffer.slice(0, idx).trim();
      try {
        const parsed = JSON.parse(line);
        if (parsed.id !== id) {
          finish(() => reject(new Error("Mismatched response id from nooopsd.")));
          return;
        }
        if (parsed.ok) {
          finish(() => resolve5(parsed.result));
        } else {
          finish(() => reject(new Error(parsed.error || `nooopsd ${op} failed`)));
        }
      } catch {
        finish(() => reject(new Error("Invalid response from nooopsd.")));
      }
    });
    socket.on("error", (err) => {
      finish(() => reject(err));
    });
    socket.on("end", () => {
      if (!settled) {
        finish(() => reject(new Error("nooopsd closed connection unexpectedly.")));
      }
    });
  });
}
async function verifyDaemonIdentity(socketPath, opts) {
  verifyDaemonSocketSafety(socketPath, opts);
  const pubKeyPath = opts?.daemonPublicKeyPath ?? defaultDaemonPaths().publicKeyPath;
  const platform = opts?.platform ?? process.platform;
  let st;
  try {
    st = fs2.lstatSync(pubKeyPath);
  } catch {
    throw new Error(`Daemon identity public key not found at ${pubKeyPath}.`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing symlinked or non-regular daemon identity public key: ${pubKeyPath}`);
  }
  if (platform !== "win32") {
    const expectedOwnerUid = opts?.expectedPubKeyOwnerUid ?? 0;
    if (st.uid !== expectedOwnerUid) {
      throw new Error(`Refusing daemon identity public key not owned by root (uid=${st.uid}): ${pubKeyPath}`);
    }
    if ((st.mode & 18) !== 0) {
      throw new Error(
        `Refusing group/world-writable daemon identity public key (mode=${(st.mode & 511).toString(8)}): ${pubKeyPath}`
      );
    }
  }
  const pinnedPem = fs2.readFileSync(pubKeyPath, "utf8");
  let pinnedKey;
  try {
    pinnedKey = crypto3.createPublicKey(pinnedPem);
  } catch {
    throw new Error(`Malformed daemon identity public key at ${pubKeyPath}.`);
  }
  if (pinnedKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Daemon identity public key at ${pubKeyPath} must be an Ed25519 key.`);
  }
  const nonce = crypto3.randomBytes(32).toString("hex");
  const res = await sendRawDaemonRpc(socketPath, "identify", { nonce }, 5e3);
  if (!res || res.signed !== true || typeof res.signatureB64 !== "string" || !res.signatureB64) {
    throw new Error("nooopsd failed to return a signed identity proof.");
  }
  if (typeof res.publicKeyPem === "string" && res.publicKeyPem.trim()) {
    let returnedKey;
    try {
      returnedKey = crypto3.createPublicKey(res.publicKeyPem);
    } catch {
      throw new Error("nooopsd returned an invalid public key during identity verification.");
    }
    const pinnedDer = pinnedKey.export({ type: "spki", format: "der" });
    const returnedDer = returnedKey.export({ type: "spki", format: "der" });
    if (!pinnedDer.equals(returnedDer)) {
      throw new Error(`Daemon identity public key mismatch against root-pinned ${pubKeyPath}.`);
    }
  }
  const message = Buffer.from(`nooopsd-id-v1|${nonce}`, "utf8");
  const sigBytes = Buffer.from(res.signatureB64, "base64");
  if (sigBytes.length === 0 || !crypto3.verify(null, message, pinnedKey, sigBytes)) {
    throw new Error(`Daemon identity signature verification failed against root-pinned ${pubKeyPath}.`);
  }
}
async function daemonRequest(socketPath, op, params = {}, timeoutMs = SLOW_CALL_OPS.has(op) ? CALL_TIMEOUT_MS : 15e3, opts) {
  verifyDaemonSocketSafety(socketPath, opts);
  if (op === "pair") {
    const env = opts?.env ?? process.env;
    const defaults = defaultDaemonPaths({ env });
    const defaultSocket = opts?.expectedDefaultSocket ?? defaults.socketPath;
    const isDefaultSocket = path2.resolve(socketPath) === path2.resolve(defaultSocket);
    const allowUnsafe = Boolean(
      opts?.allowCustomSocket || env.NOOOPS_ALLOW_UNSAFE_SOCKET === "1" && (env.VITEST || env.NOOOPS_TEST_MODE === "1")
    );
    if (!isDefaultSocket && !allowUnsafe) {
      throw new Error(
        `Refusing to send permanent device credentials to custom daemon socket "${socketPath}". Use ${defaults.socketPath} (or set NOOOPS_ALLOW_UNSAFE_SOCKET=1 in isolated tests).`
      );
    }
    if (opts?.daemonPublicKeyPath) {
      await verifyDaemonIdentity(socketPath, opts);
    } else if (isDefaultSocket) {
      let hasPubKeyEntry = false;
      try {
        fs2.lstatSync(defaults.publicKeyPath);
        hasPubKeyEntry = true;
      } catch {
        hasPubKeyEntry = false;
      }
      if (hasPubKeyEntry) {
        await verifyDaemonIdentity(socketPath, { ...opts, daemonPublicKeyPath: defaults.publicKeyPath });
      } else if ((opts?.platform ?? process.platform) === "linux" && !allowUnsafe) {
        throw new Error(
          `Refusing to pair with nooopsd: missing root-pinned daemon identity key at ${defaults.publicKeyPath}.`
        );
      }
    }
  }
  return await sendRawDaemonRpc(socketPath, op, params, timeoutMs);
}
var PROBE_TIMEOUT_MS = 5e3;
async function probeDaemon(socketPath, opts) {
  if (!socketPath) {
    return { available: false };
  }
  let socketPresent = false;
  try {
    fs2.lstatSync(socketPath);
    socketPresent = true;
  } catch {
    return { available: false };
  }
  try {
    verifyDaemonSocketSafety(socketPath, opts);
    const res = await daemonRequest(socketPath, "health", {}, PROBE_TIMEOUT_MS, opts);
    if (res?.running) {
      return { available: true, protectionMode: res.protectionMode, openFaceSigning: res.openFaceSigning };
    }
    return { available: false, socketPresent, failureReason: "Daemon health check reported not running." };
  } catch (err) {
    return {
      available: false,
      socketPresent,
      failureReason: err instanceof Error ? err.message : String(err)
    };
  }
}

// src/menu.ts
import { emitKeypressEvents } from "node:readline";

// src/ui.ts
function shouldUseColor(stream = process.stdout, env = process.env) {
  if (env.NO_COLOR && env.NO_COLOR.length > 0) return false;
  if (env.FORCE_COLOR === "0") return false;
  if (env.FORCE_COLOR === "1") return true;
  if (!stream.isTTY) return false;
  if (env.TERM === "dumb") return false;
  return true;
}
function supportsTrueColor(env = process.env) {
  const ct = (env.COLORTERM ?? "").toLowerCase();
  if (ct === "truecolor" || ct === "24bit" || Boolean(env.WT_SESSION)) return true;
  const prog = env.TERM_PROGRAM ?? "";
  if (prog === "iTerm.app" || prog === "WezTerm" || prog === "vscode" || prog === "Ghostty") return true;
  const term = (env.TERM ?? "").toLowerCase();
  return term.includes("truecolor") || term.includes("direct") || term.includes("256color") || term.includes("kitty") || term.includes("alacritty") || term.includes("wezterm") || term.includes("foot");
}
function createCliTheme(stream = process.stdout, env = process.env) {
  const color = shouldUseColor(stream, env);
  if (!color) {
    const id = (s) => s;
    return {
      color: false,
      trueColor: false,
      green: id,
      amber: id,
      red: id,
      muted: id,
      soft: id,
      bright: id,
      bold: id,
      border: id,
      ok: "\u2713",
      warn: "!",
      err: "\u2717",
      dot: "\u25CF",
      wait: "..."
    };
  }
  const tc = supportsTrueColor(env);
  const wrap = (code) => (s) => `\x1B[${code}m${s}\x1B[0m`;
  const green = wrap(tc ? "38;2;75;226;119" : "92");
  const amber = wrap(tc ? "38;2;255;185;95" : "93");
  const red = wrap(tc ? "38;2;255;180;171" : "91");
  const bright = wrap(tc ? "38;2;218;227;238" : "97");
  const soft = wrap(tc ? "38;2;181;193;207" : "37");
  const muted = wrap(tc ? "38;2;163;172;182" : "90");
  const border = wrap(tc ? "38;2;90;98;108" : "90");
  const bold = wrap("1");
  return {
    color: true,
    trueColor: tc,
    green,
    amber,
    red,
    muted,
    soft,
    bright,
    bold,
    border,
    ok: green("\u2713"),
    warn: amber("\u25B2"),
    err: red("\u2717"),
    dot: green("\u25CF"),
    wait: amber("\u25CC")
  };
}
function toneFn(theme, tone) {
  switch (tone) {
    case "green":
      return theme.green;
    case "amber":
      return theme.amber;
    case "red":
      return theme.red;
    default:
      return theme.border;
  }
}
var MASCOT_PIXEL_ROWS = [
  "...........GGGGGG...............",
  "........GGGGGGGGGGG.............",
  ".......GGGGGGGGGGGGGG...........",
  "......GGGGGGGGGDDD.......GGG....",
  "....GGGGGGGGGGDDGGG.....GGDG....",
  "....GDDDDDDGGGDGDDDGG..GGDDGG...",
  "...GDDDDDDDDGDDGDDDGGGGGGGDDG...",
  "..GDDDDDDDDDGDDGDDGGGGGGGGGGG...",
  "..GGGGGGGDDDDDDGGGGGGGGGGGGGG...",
  ".GGGGGGGGGDDDDDGGGGGDGGGGGDDGG..",
  ".GGGGGGGGGGDDDDGGGDDDDDGGDDDDDG.",
  "GGGGGGGGGGGDDDGGGDDDDDDDGDWWDDGG",
  "GGGGGGGGGGGDDGGDDDDDWWDDGGDDDGG.",
  "GGGDDDDDDGDDDGGGGDDDDDDGGDDGGG..",
  "GGDDDDDDDDDDDDGGGGGGGGGGGGGGG...",
  "GDDDDDDDDDDDDDDDGGGGGGGGGGGG....",
  "DDDDDGGGGDDDDDDDGGGGGGGGGGG.....",
  "DDDGGGGGGDDDDDDGGGGGGDDDDDG.....",
  ".DGGGGGGGGDDDDGGGGGGGGDDDGG.....",
  ".DGGGGGGGGDDDDGGGGGGGGDDGGGG....",
  ".GGGGGGGDDDDDGGGGGGGGGGDGGG.....",
  "..GGGGGDDDDDGGGGGGGDDDGDGGD.....",
  "..GGGGDDDDDDGGGGGGGGDDDDDDG.....",
  "...GGDDDDGGGGGGGGGDGGGDDDGGG....",
  "....GDDDGGGGGGGGGGGDGGGGGGGG....",
  "....DDDDGGDGGGGGGGGDDGGGGGGG....",
  ".....DDGGGDGGGGGGGGDDGGGGGGG....",
  "......DGGGGDGGGGGGDDDGGGGGG.....",
  "........GGGDGGGGGGGGDDGGGGG.....",
  "............DGGGGGGGGDDGGGGG...."
];
var MASCOT_RGB = {
  G: [70, 219, 117],
  D: [6, 16, 24],
  W: [218, 227, 238]
};
function rgbSgr(code, bg) {
  const [r, g, b] = MASCOT_RGB[code];
  return `${bg ? 48 : 38};2;${r};${g};${b}`;
}
function renderHalfBlockMascotLines() {
  const lines = [];
  for (let y = 0; y < MASCOT_PIXEL_ROWS.length; y += 2) {
    const top = MASCOT_PIXEL_ROWS[y];
    const bot = MASCOT_PIXEL_ROWS[y + 1];
    let last = -1;
    for (let x = 0; x < top.length; x++) {
      if (top[x] !== "." || bot[x] !== ".") last = x;
    }
    let line = "";
    let prevStyle = "";
    for (let x = 0; x <= last; x++) {
      const a = top[x];
      const b = bot[x];
      let ch;
      let style;
      if (a === "." && b === ".") {
        ch = " ";
        style = "39;49";
      } else if (a === b) {
        ch = "\u2588";
        style = `${rgbSgr(a, false)};49`;
      } else if (a === ".") {
        ch = "\u2584";
        style = `${rgbSgr(b, false)};49`;
      } else if (b === ".") {
        ch = "\u2580";
        style = `${rgbSgr(a, false)};49`;
      } else {
        ch = "\u2580";
        style = `${rgbSgr(a, false)};${rgbSgr(b, true)}`;
      }
      if (style !== prevStyle) {
        line += `\x1B[${style}m`;
        prevStyle = style;
      }
      line += ch;
    }
    lines.push(`${line}\x1B[0m`);
  }
  return lines;
}
function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}
function wrapPlainText(text, width) {
  if (width <= 8 || text.length <= width) return [text];
  const words = text.split(/\s+/);
  const lines = [];
  let current = "";
  for (const word of words) {
    if (!current) {
      if (word.length <= width) {
        current = word;
      } else {
        for (let i = 0; i < word.length; i += width) {
          const slice = word.slice(i, i + width);
          if (i + width < word.length) lines.push(slice);
          else current = slice;
        }
      }
    } else if (current.length + 1 + word.length <= width) {
      current = `${current} ${word}`;
    } else {
      lines.push(current);
      if (word.length <= width) {
        current = word;
      } else {
        current = "";
        for (let i = 0; i < word.length; i += width) {
          const slice = word.slice(i, i + width);
          if (i + width < word.length) lines.push(slice);
          else current = slice;
        }
      }
    }
  }
  if (current) lines.push(current);
  return lines.length > 0 ? lines : [text];
}
function wrapMessage(text, stream = process.stdout, opts = {}) {
  if (!stream.isTTY) return [text];
  const columns = stream.columns ?? 100;
  const indent = opts.indent ?? 2;
  const first = Math.max(20, columns - 1 - (opts.prefixWidth ?? 0));
  const rest = Math.max(20, columns - 1 - indent);
  const lines = [];
  let current = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    const limit = lines.length === 0 ? first : rest;
    if (!current) current = word;
    else if (current.length + 1 + word.length <= limit) current = `${current} ${word}`;
    else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  if (lines.length === 0) return [text];
  return lines.map((l, i) => i === 0 ? l : `${" ".repeat(indent)}${l}`);
}
function formatHelpRow(name, desc, nameWidth, columns, paintName = (s) => s, paintDesc = (s) => s) {
  const indent = 2 + nameWidth + 2;
  const room = columns - indent - 1;
  if (room >= 24) {
    const lines2 = wrapPlainText(desc, room);
    return [
      `  ${paintName(name.padEnd(nameWidth))}  ${paintDesc(lines2[0])}`,
      ...lines2.slice(1).map((l) => `${" ".repeat(indent)}${paintDesc(l)}`)
    ].join("\n");
  }
  const lines = wrapPlainText(desc, Math.max(20, columns - 7));
  return [`  ${paintName(name)}`, ...lines.map((l) => `      ${paintDesc(l)}`)].join("\n");
}
function formatWrappedKeyValues(rows, theme = createCliTheme(process.stdout), maxLineWidth = 76) {
  const labelWidth = rows.reduce((max, [k]) => Math.max(max, k.length), 0) + 2;
  const valueWidth = Math.max(20, maxLineWidth - labelWidth);
  const indent = " ".repeat(labelWidth);
  const out = [];
  for (const [label, rawValue, styleFn] of rows) {
    const wrapped = wrapPlainText(rawValue, valueWidth);
    const paint = styleFn ?? ((s) => s);
    out.push(`${theme.muted(`${label}:`.padEnd(labelWidth))}${paint(wrapped[0])}`);
    for (let i = 1; i < wrapped.length; i++) {
      out.push(`${indent}${paint(wrapped[i])}`);
    }
  }
  return out;
}
var MASCOT_SIDE_WIDTH = MASCOT_PIXEL_ROWS[0].length + 3;
var HERO_MIN_COLUMNS = 88;
var HERO_TEXT_WIDTH = HERO_MIN_COLUMNS - MASCOT_SIDE_WIDTH - 1;
function renderMascotSideBySide(rightLines, theme = createCliTheme(process.stdout), columns = process.stdout.columns ?? 100) {
  if (!theme.color || !theme.trueColor) {
    return rightLines.join("\n");
  }
  const mascot = renderHalfBlockMascotLines();
  const padWidth = mascot.reduce((max, l) => Math.max(max, stripAnsi(l).length), 0);
  const widestRight = rightLines.reduce((max, l) => Math.max(max, stripAnsi(l).length), 0);
  if (columns < padWidth + 32 || columns < padWidth + 3 + widestRight + 1) {
    return [...mascot, "", ...rightLines].join("\n");
  }
  const emptyCol = " ".repeat(padWidth);
  const totalRows = Math.max(mascot.length, rightLines.length);
  const topOffset = Math.max(0, Math.floor((mascot.length - rightLines.length) / 2));
  const out = [];
  for (let i = 0; i < totalRows; i++) {
    const rawLeft = mascot[i] ?? "";
    const leftPad = " ".repeat(Math.max(0, padWidth - stripAnsi(rawLeft).length));
    const left = rawLeft ? `${rawLeft}${leftPad}` : emptyCol;
    const rightIdx = i - topOffset;
    const right = rightIdx >= 0 && rightIdx < rightLines.length ? rightLines[rightIdx] : "";
    out.push(right ? `${left}   ${right}` : left);
  }
  return out.join("\n");
}
function formatPanel(title, lines, opts) {
  const theme = opts?.theme ?? createCliTheme(process.stderr);
  const paint = toneFn(theme, opts?.tone ?? "green");
  const out = [];
  out.push(`${paint("\u256D\u2500")} ${title}`);
  for (const line of lines) {
    out.push(line ? `${paint("\u2502")}  ${line}` : paint("\u2502"));
  }
  if (opts?.footer) {
    out.push(`${paint("\u2570\u2500")} ${opts.footer}`);
  } else {
    out.push(`${paint("\u2570")}${paint("\u2500".repeat(28))}`);
  }
  return out.join("\n");
}
function formatKeyValues(rows, theme = createCliTheme(process.stdout)) {
  const width = rows.reduce((max, [k]) => Math.max(max, k.length), 0);
  return rows.map(([label, val]) => `${theme.muted(`${label}:`.padEnd(width + 2))}${val}`);
}

// src/menu.ts
function createMenuSurface() {
  return { lines: 0, cursorHidden: false };
}
function clearMenuSurface(surface, write = (text) => process.stderr.write(text), isTTY = Boolean(process.stderr.isTTY)) {
  if (!isTTY) {
    surface.lines = 0;
    surface.cursorHidden = false;
    return;
  }
  let buf = "";
  if (surface.lines > 0 || surface.cursorHidden) {
    buf += "\x1B[?2026h";
    if (surface.lines > 0) {
      buf += `\r\x1B[${surface.lines}A\x1B[J`;
      surface.lines = 0;
    }
    if (surface.cursorHidden) {
      buf += "\x1B[?25h";
      surface.cursorHidden = false;
    }
    buf += "\x1B[?2026l";
    write(buf);
  }
}
function normalizeItem(raw) {
  if (typeof raw === "string") {
    return { label: sanitizeSingleLineText(raw) };
  }
  return {
    ...raw,
    label: sanitizeSingleLineText(raw.label),
    badge: raw.badge ? sanitizeSingleLineText(raw.badge) : void 0,
    command: raw.command ? sanitizeSingleLineText(raw.command) : void 0,
    description: raw.description ? sanitizeSingleLineText(raw.description) : void 0
  };
}
function truncate(text, max) {
  if (max <= 0) return "";
  if (text.length <= max) return text;
  if (max === 1) return "\u2026";
  return text.slice(0, max - 1) + "\u2026";
}
function renderRow(item, isSelected, theme, layout) {
  const rail = theme.border("\u2502");
  const selector = isSelected ? theme.green("\u203A ") : "  ";
  const badgeRaw = item.badge ? ` ${item.badge}` : "";
  const chevronRaw = item.submenu ? "  \u203A" : "";
  const showDetail = layout.hasRightColumn && layout.innerWidth >= layout.leftColWidth + 18;
  const maxLeft = showDetail ? layout.leftColWidth : layout.innerWidth;
  const reservedTail = badgeRaw.length + chevronRaw.length;
  const maxLabel = Math.max(4, maxLeft - reservedTail);
  const labelText = truncate(item.label, maxLabel);
  const showBadge = Boolean(item.badge) && labelText.length + badgeRaw.length + chevronRaw.length <= maxLeft;
  const badgeText = showBadge ? badgeRaw : "";
  const showChevron = Boolean(item.submenu) && labelText.length + badgeText.length + chevronRaw.length <= maxLeft;
  const styledLabel = isSelected ? theme.green(theme.bold(labelText)) : item.muted ? theme.muted(labelText) : theme.bright(labelText);
  const styledBadge = badgeText ? item.badgeTone === "muted" ? theme.muted(badgeText) : theme.green(badgeText) : "";
  let leftVisibleLen = labelText.length + badgeText.length;
  let leftPart = `${styledLabel}${styledBadge}`;
  if (showChevron) {
    if (showDetail) {
      const padToChevron = Math.max(2, layout.leftColWidth - leftVisibleLen - 1);
      leftPart += " ".repeat(padToChevron) + (isSelected ? theme.green("\u203A") : theme.muted("\u203A"));
      leftVisibleLen += padToChevron + 1;
    } else {
      leftPart += "  " + (isSelected ? theme.green("\u203A") : theme.muted("\u203A"));
      leftVisibleLen += 3;
    }
  }
  if (!showDetail) {
    return `${rail}  ${selector}${leftPart}`;
  }
  const gapAfterLeft = Math.max(3, layout.leftColWidth - leftVisibleLen + 3);
  const rightBudget = layout.innerWidth - (leftVisibleLen + gapAfterLeft);
  if (rightBudget <= 6) {
    return `${rail}  ${selector}${leftPart}`;
  }
  let rightPart = "";
  if (layout.separateCmdCol && item.command) {
    const cmdText = truncate(item.command, Math.min(layout.cmdColWidth, rightBudget));
    const styledCmd = isSelected ? theme.green(cmdText) : theme.soft(cmdText);
    const descBudget = rightBudget - layout.cmdColWidth - 3;
    if (item.description && descBudget >= 16 && cmdText.length <= layout.cmdColWidth) {
      const cmdPad = " ".repeat(Math.max(3, layout.cmdColWidth - cmdText.length + 3));
      rightPart = `${styledCmd}${cmdPad}${theme.muted(truncate(item.description, descBudget))}`;
    } else {
      rightPart = styledCmd;
    }
  } else if (item.command && item.description) {
    const sep2 = " \xB7 ";
    if (item.command.length + sep2.length + 14 <= rightBudget) {
      const descText = truncate(item.description, rightBudget - item.command.length - sep2.length);
      rightPart = `${theme.green(item.command)}${theme.muted(sep2 + descText)}`;
    } else {
      rightPart = theme.green(truncate(item.command, rightBudget));
    }
  } else if (item.command) {
    rightPart = theme.green(truncate(item.command, rightBudget));
  } else if (item.description) {
    rightPart = theme.muted(truncate(item.description, rightBudget));
  }
  return rightPart ? `${rail}  ${selector}${leftPart}${" ".repeat(gapAfterLeft)}${rightPart}` : `${rail}  ${selector}${leftPart}`;
}
function selectOption(title, rawItems, opts = {}, initial = 0) {
  const items = rawItems.map(normalizeItem);
  const input = opts.input ?? process.stdin;
  const write = opts.stderrWrite ?? ((text) => process.stderr.write(text));
  const isTTY = opts.isTTY ?? Boolean(process.stderr.isTTY);
  const theme = createCliTheme({ isTTY }, opts.env ?? process.env);
  const surface = opts.surface ?? createMenuSurface();
  const clearOnFinish = opts.clearOnFinish ?? true;
  const wasRaw = Boolean(input.isRaw);
  const wasPaused = input.isPaused();
  let selected = Math.max(0, Math.min(initial, Math.max(0, items.length - 1)));
  const cleanTitle = sanitizeSingleLineText(title);
  const cleanSubtitle = opts.subtitle ? sanitizeSingleLineText(opts.subtitle) : void 0;
  function buildFrame() {
    const columns = opts.columns ?? process.stderr.columns ?? 100;
    const rows = opts.rows ?? process.stderr.rows ?? 24;
    const maxLineWidth = Math.max(20, columns - 1);
    const innerWidth = Math.max(12, maxLineWidth - 5);
    const headerLines = cleanSubtitle ? 3 : 2;
    const footerLines = 1;
    const maxVisibleSlots = Math.max(1, rows - headerLines - footerLines - 3);
    const totalSpacers = items.reduce((n, item, idx) => n + (idx > 0 && item.gapBefore ? 1 : 0), 0);
    const needsScroll = items.length + totalSpacers > maxVisibleSlots;
    const visibleItemCount = needsScroll ? Math.max(1, Math.min(items.length, maxVisibleSlots - 2)) : items.length;
    const first = needsScroll ? Math.max(0, Math.min(selected - Math.floor(visibleItemCount / 2), items.length - visibleItemCount)) : 0;
    const last = first + visibleItemCount;
    const commandCount = items.filter((item) => Boolean(item.command)).length;
    const submenuCount = items.filter((item) => Boolean(item.submenu)).length;
    const separateCmdCol = commandCount >= 2 && submenuCount === 0;
    const maxCmdLen = separateCmdCol ? items.reduce((m, item) => Math.max(m, item.command?.length ?? 0), 0) : 0;
    const cmdColWidth = Math.min(maxCmdLen, Math.max(14, Math.floor(innerWidth * 0.3)));
    const maxLeftPlain = items.reduce((m, item) => {
      const len = item.label.length + (item.badge ? item.badge.length + 1 : 0) + (item.submenu ? 3 : 0);
      return Math.max(m, len);
    }, 0);
    const hasRightColumn = items.some((item) => Boolean(item.command || item.description));
    const leftColWidth = hasRightColumn ? Math.min(Math.max(maxLeftPlain, 22), Math.max(24, Math.floor(innerWidth * 0.46))) : innerWidth;
    const rail = theme.border("\u2502");
    const frame = [];
    const titleBudget = Math.max(8, maxLineWidth - 3);
    frame.push(`${theme.green("\u256D\u2500")} ${theme.bold(theme.bright(truncate(cleanTitle, titleBudget)))}`);
    if (cleanSubtitle) {
      frame.push(`${rail}  ${theme.muted(truncate(cleanSubtitle, Math.max(8, maxLineWidth - 3)))}`);
    }
    frame.push(rail);
    if (needsScroll && first > 0) {
      frame.push(`${rail}    ${theme.muted(`\u2191 ${first} more`)}`);
    }
    for (let i = first; i < last; i++) {
      const item = items[i];
      if (!needsScroll && i > first && item.gapBefore) {
        frame.push(rail);
      }
      frame.push(
        renderRow(item, i === selected, theme, {
          innerWidth,
          leftColWidth,
          cmdColWidth,
          separateCmdCol,
          hasRightColumn
        })
      );
    }
    if (needsScroll && last < items.length) {
      frame.push(`${rail}    ${theme.muted(`\u2193 ${items.length - last} more`)}`);
    }
    const defaultHint = maxLineWidth < 46 ? "\u2191\u2193 Move \xB7 Enter Select \xB7 Esc Back" : opts.allowLeftBack ? "\u2191\u2193 Move \xB7 Enter Select \xB7 \u2190/Esc Back" : "\u2191\u2193 Move \xB7 Enter Select \xB7 Esc Quit";
    const hintText = truncate(sanitizeSingleLineText(opts.hint ?? defaultHint), Math.max(8, maxLineWidth - 3));
    frame.push(`${theme.border("\u2570\u2500")} ${theme.muted(hintText)}`);
    return frame;
  }
  function draw() {
    const frame = buildFrame();
    let buf = "";
    if (isTTY) {
      buf += "\x1B[?2026h";
      if (!surface.cursorHidden) {
        buf += "\x1B[?25l";
        surface.cursorHidden = true;
      }
      if (surface.lines > 0) {
        buf += `\r\x1B[${surface.lines}A`;
      }
      for (const line of frame) {
        buf += `${line}\x1B[K
`;
      }
      if (frame.length < surface.lines) {
        buf += "\x1B[J";
      }
      buf += "\x1B[?2026l";
    } else {
      buf = frame.join("\n") + "\n";
    }
    surface.lines = frame.length;
    write(buf);
  }
  return new Promise((resolve5, reject) => {
    function close(shouldClear) {
      input.off("keypress", onKey);
      input.off("end", quit);
      process.stderr.off("resize", draw);
      if (typeof input.setRawMode === "function") {
        input.setRawMode(wasRaw);
      }
      if (wasPaused || input === process.stdin) input.pause();
      if (shouldClear) {
        clearMenuSurface(surface, write, isTTY);
      }
    }
    function finish(value) {
      const shouldClear = clearOnFinish || value === "quit";
      close(shouldClear);
      resolve5(value);
    }
    function quit() {
      finish("quit");
    }
    function onKey(_text, key) {
      if (key.ctrl && (key.name === "c" || key.name === "d")) return quit();
      switch (key.name) {
        case "escape":
          return finish("back");
        case "left":
        case "backspace":
          if (opts.allowLeftBack) return finish("back");
          return;
        case "right":
          if (items[selected]?.submenu) return finish(selected);
          return;
        case "return":
        case "enter":
          return finish(selected);
        case "up":
        case "k":
          selected = (selected + items.length - 1) % items.length;
          break;
        case "down":
        case "j":
          selected = (selected + 1) % items.length;
          break;
        case "home":
          selected = 0;
          break;
        case "end":
          selected = items.length - 1;
          break;
        default:
          return;
      }
      draw();
    }
    try {
      emitKeypressEvents(input);
      if (typeof input.setRawMode === "function") {
        input.setRawMode(true);
      }
      input.on("keypress", onKey);
      input.once("end", quit);
      process.stderr.on("resize", draw);
      input.resume();
      draw();
    } catch (error) {
      close(true);
      reject(error);
    }
  });
}

// src/own-daemon.ts
import { spawnSync } from "node:child_process";
import * as fs3 from "node:fs";
import * as os from "node:os";
import * as path3 from "node:path";
var DAEMON_SETUP_PATH = "/usr/local/lib/nooops/nooops-setup";
var DAEMON_CONFIG_PATH = "/etc/nooops/config.json";
function needsOwnDaemon(opts) {
  if ((opts.platform ?? process.platform) !== "linux") return false;
  if (opts.env.NOOOPS_DISABLE_DAEMON === "1" || opts.env.NOOOPS_SOCKET_PATH?.trim()) return false;
  const uid = opts.uid ?? process.getuid?.();
  if (!uid) return false;
  if (fs3.lstatSync(path3.join(opts.usersDir ?? DEFAULT_DAEMON_USERS_DIR, String(uid)), { throwIfNoEntry: false })) {
    return false;
  }
  try {
    const cfg = JSON.parse(fs3.readFileSync(opts.configPath ?? DAEMON_CONFIG_PATH, "utf8"));
    if (typeof cfg.allowedUid !== "number" || cfg.allowedUid === uid) return false;
    const st = fs3.lstatSync(opts.setupPath ?? DAEMON_SETUP_PATH);
    return st.isFile() && st.uid === (opts.setupOwnerUid ?? 0) && (st.mode & 18) === 0;
  } catch {
    return false;
  }
}
function runSetupWithSudo(setupPath, userName) {
  return spawnSync("sudo", [setupPath, "--add-user", userName, "--yes"], { stdio: "inherit" }).status === 0;
}
async function offerOwnDaemon(opts) {
  if (!needsOwnDaemon(opts)) return false;
  const setupPath = opts.setupPath ?? DAEMON_SETUP_PATH;
  const userName = opts.userName ?? os.userInfo().username;
  opts.writeErr(
    "\nNoOops runs on this computer for another user. You can have your own protected service, separate from theirs. An administrator password is needed once.\n"
  );
  const answer = (await opts.prompt("  Set it up now? [Y/n] ")).trim().toLowerCase();
  if (answer !== "" && answer !== "y" && answer !== "yes") return false;
  if ((opts.runSetup ?? runSetupWithSudo)(setupPath, userName)) {
    opts.writeErr("\nYour service is ready. Log out and in again, then run: nooops connect\n");
  } else {
    opts.writeErr(
      `
That needs an administrator. Ask one to run:
  sudo ${setupPath} --add-user ${userName}
Then log out and in again, and run: nooops connect
To connect without the protected service: nooops connect --passphrase
`
    );
  }
  return true;
}

// src/updater.ts
import { spawnSync as spawnSync2 } from "node:child_process";
import * as crypto5 from "node:crypto";
import * as fs4 from "node:fs";
import * as os2 from "node:os";
import * as path4 from "node:path";

// src/tuf.ts
import * as crypto4 from "node:crypto";
function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite number.");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => item === void 0 ? "null" : canonicalJson(item));
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value;
    const keys = Object.keys(obj).sort();
    const parts = [];
    for (const key of keys) {
      const val = obj[key];
      if (val === void 0) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(val)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonicalJson: ${typeof value}`);
}
function sha256Hex(data) {
  return crypto4.createHash("sha256").update(data).digest("hex");
}
function computeKeyId(publicKeyPem) {
  return sha256Hex(Buffer.from(publicKeyPem, "utf8")).slice(0, 16);
}
function hashMetadataEnvelope(envelope) {
  return sha256Hex(Buffer.from(canonicalJson(envelope), "utf8"));
}
function assertNotExpired(expires, now, label) {
  const expiresMs = Date.parse(expires);
  if (!Number.isFinite(expiresMs)) {
    throw new Error(`Invalid expiration timestamp for ${label}: "${expires}".`);
  }
  if (expiresMs <= now.getTime()) {
    throw new Error(`TUF ${label} metadata expired at ${expires}.`);
  }
}
function verifyThresholdSignatures(envelope, keys, role, roleName = "role") {
  if (!envelope || typeof envelope !== "object" || envelope.signed === void 0 || !Array.isArray(envelope.signatures)) {
    throw new Error(`Malformed signed envelope for ${roleName}.`);
  }
  if (!role || !Number.isInteger(role.threshold) || role.threshold < 1 || !Array.isArray(role.keyids)) {
    throw new Error(`Invalid role policy for ${roleName}.`);
  }
  const canonicalPayload = Buffer.from(canonicalJson(envelope.signed), "utf8");
  const allowedKeyIds = new Set(role.keyids);
  const validKeyIds = /* @__PURE__ */ new Set();
  const validSpkiDer = /* @__PURE__ */ new Set();
  for (const entry of envelope.signatures) {
    if (!entry || typeof entry.keyid !== "string" || typeof entry.sig !== "string") continue;
    if (!allowedKeyIds.has(entry.keyid)) continue;
    if (validKeyIds.has(entry.keyid)) continue;
    const publicKeyPem = keys && Object.prototype.hasOwnProperty.call(keys, entry.keyid) ? keys[entry.keyid] : void 0;
    if (typeof publicKeyPem !== "string" || !publicKeyPem.trim()) continue;
    if (computeKeyId(publicKeyPem) !== entry.keyid) continue;
    try {
      const pubKey = crypto4.createPublicKey(publicKeyPem);
      if (pubKey.asymmetricKeyType !== "ed25519") continue;
      const spkiDer = pubKey.export({ type: "spki", format: "der" }).toString("base64");
      if (validSpkiDer.has(spkiDer)) continue;
      const sigBytes = Buffer.from(entry.sig, "base64");
      if (sigBytes.length === 0) continue;
      if (crypto4.verify(null, canonicalPayload, pubKey, sigBytes)) {
        validKeyIds.add(entry.keyid);
        validSpkiDer.add(spkiDer);
      }
    } catch {
    }
  }
  if (validKeyIds.size < role.threshold) {
    throw new Error(
      `Insufficient valid signatures for ${roleName}: got ${validKeyIds.size}, required ${role.threshold}.`
    );
  }
  return [...validKeyIds];
}
function assertValidRootShape(root, label) {
  if (!root || typeof root !== "object" || !root.signed || root.signed.type !== "root") {
    throw new Error(`Invalid ${label} metadata: expected type "root".`);
  }
  if (!Number.isInteger(root.signed.version) || root.signed.version < 1) {
    throw new Error(`Invalid ${label} version: ${String(root.signed.version)}.`);
  }
  if (!root.signed.keys || !root.signed.roles?.root || !root.signed.roles?.targets || !root.signed.roles?.timestamp) {
    throw new Error(`Incomplete ${label} metadata keys or roles.`);
  }
}
function verifyRootRotation(trustedRoot, rootChain, now = /* @__PURE__ */ new Date()) {
  assertValidRootShape(trustedRoot, "trusted root");
  verifyThresholdSignatures(
    trustedRoot,
    trustedRoot.signed.keys,
    trustedRoot.signed.roles.root,
    `trusted root v${trustedRoot.signed.version}`
  );
  let current = trustedRoot;
  for (let i = 0; i < rootChain.length; i += 1) {
    const next = rootChain[i];
    assertValidRootShape(next, `root chain[${i}]`);
    if (i === 0 && next.signed.version === current.signed.version) {
      if (canonicalJson(next.signed) !== canonicalJson(current.signed)) {
        throw new Error(`Root equivocation detected at version ${current.signed.version}.`);
      }
      verifyThresholdSignatures(next, current.signed.keys, current.signed.roles.root, `root v${current.signed.version}`);
      current = next;
      continue;
    }
    if (next.signed.version <= current.signed.version) {
      throw new Error(
        `Root version rollback rejected: received v${next.signed.version}, current is v${current.signed.version}.`
      );
    }
    if (next.signed.version !== current.signed.version + 1) {
      throw new Error(
        `Root version gap rejected: expected v${current.signed.version + 1}, got v${next.signed.version}.`
      );
    }
    verifyThresholdSignatures(
      next,
      current.signed.keys,
      current.signed.roles.root,
      `root v${next.signed.version} (previous root threshold)`
    );
    verifyThresholdSignatures(
      next,
      next.signed.keys,
      next.signed.roles.root,
      `root v${next.signed.version} (new root threshold)`
    );
    current = next;
  }
  assertNotExpired(current.signed.expires, now, `root v${current.signed.version}`);
  return current;
}
function compareSemver(a, b) {
  const parse = (raw) => {
    const match = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(raw).trim());
    if (!match) {
      throw new Error(`Invalid semantic version "${raw}". Expected major.minor.patch.`);
    }
    return [Number(match[1]), Number(match[2]), Number(match[3])];
  };
  const [aMaj, aMin, aPat] = parse(a);
  const [bMaj, bMin, bPat] = parse(b);
  if (aMaj !== bMaj) return aMaj < bMaj ? -1 : 1;
  if (aMin !== bMin) return aMin < bMin ? -1 : 1;
  if (aPat !== bPat) return aPat < bPat ? -1 : 1;
  return 0;
}
var MAX_METADATA_VERSION_JUMP = 1e4;
function verifyReleaseBundle(opts) {
  const now = opts.now ?? /* @__PURE__ */ new Date();
  const verifiedRoot = verifyRootRotation(opts.trustedRoot, opts.rootChain ?? [], now);
  if (!opts.timestamp?.signed || opts.timestamp.signed.type !== "timestamp") {
    throw new Error('Invalid timestamp metadata: expected type "timestamp".');
  }
  if (!Number.isInteger(opts.timestamp.signed.version) || opts.timestamp.signed.version < 1) {
    throw new Error(`Invalid timestamp version: ${String(opts.timestamp.signed.version)}.`);
  }
  if (opts.minTimestampVersion !== void 0 && opts.timestamp.signed.version < opts.minTimestampVersion) {
    throw new Error(
      `Timestamp version rollback rejected: v${opts.timestamp.signed.version} < v${opts.minTimestampVersion}.`
    );
  }
  if (opts.timestamp.signed.version - (opts.minTimestampVersion ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Timestamp version jump rejected: v${opts.timestamp.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${opts.minTimestampVersion ?? 0}.`
    );
  }
  assertNotExpired(opts.timestamp.signed.expires, now, "timestamp");
  verifyThresholdSignatures(
    opts.timestamp,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.timestamp,
    "timestamp"
  );
  if (!opts.targets?.signed || opts.targets.signed.type !== "targets") {
    throw new Error('Invalid targets metadata: expected type "targets".');
  }
  if (!Number.isInteger(opts.targets.signed.version) || opts.targets.signed.version < 1) {
    throw new Error(`Invalid targets version: ${String(opts.targets.signed.version)}.`);
  }
  if (opts.minTargetsVersion !== void 0 && opts.targets.signed.version < opts.minTargetsVersion) {
    throw new Error(
      `Targets version rollback rejected: v${opts.targets.signed.version} < v${opts.minTargetsVersion}.`
    );
  }
  if (opts.targets.signed.version - (opts.minTargetsVersion ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Targets version jump rejected: v${opts.targets.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${opts.minTargetsVersion ?? 0}.`
    );
  }
  assertNotExpired(opts.targets.signed.expires, now, "targets");
  verifyThresholdSignatures(
    opts.targets,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.targets,
    "targets"
  );
  if (opts.targets.signed.version !== opts.timestamp.signed.targetsVersion) {
    throw new Error(
      `Targets version mismatch: timestamp expects v${opts.timestamp.signed.targetsVersion}, got v${opts.targets.signed.version}.`
    );
  }
  const actualTargetsSha256 = hashMetadataEnvelope(opts.targets);
  if (actualTargetsSha256 !== opts.timestamp.signed.targetsSha256.toLowerCase()) {
    throw new Error("Targets metadata SHA-256 does not match signed timestamp.");
  }
  const targetInfo = opts.targets.signed.targets?.[opts.targetName];
  if (!targetInfo) {
    throw new Error(`Target "${opts.targetName}" not found in targets metadata.`);
  }
  if (compareSemver(targetInfo.version, opts.currentVersion) < 0) {
    throw new Error(
      `Version downgrade rejected for "${opts.targetName}": candidate ${targetInfo.version} < current ${opts.currentVersion}.`
    );
  }
  if (!Number.isInteger(targetInfo.size) || targetInfo.size < 0) {
    throw new Error(`Invalid target size for "${opts.targetName}": ${String(targetInfo.size)}.`);
  }
  if (opts.binaryBytes.byteLength !== targetInfo.size) {
    throw new Error(
      `Target byte size mismatch for "${opts.targetName}": expected ${targetInfo.size}, got ${opts.binaryBytes.byteLength}.`
    );
  }
  const actualBinarySha256 = sha256Hex(opts.binaryBytes);
  if (actualBinarySha256 !== targetInfo.sha256.toLowerCase()) {
    throw new Error(
      `Target SHA-256 mismatch for "${opts.targetName}": expected ${targetInfo.sha256}, got ${actualBinarySha256}.`
    );
  }
  return { verifiedRoot, targetInfo };
}

// src/updater.ts
var CLI_VERSION = "0.1.19";
var DEFAULT_RELEASE_ORIGIN = "https://nooops.dev";
var DEFAULT_BACKGROUND_TIMEOUT_MS = 1500;
var DEFAULT_EXPLICIT_TIMEOUT_MS = 1e4;
var MAX_METADATA_BYTES = 1024 * 1024;
var MAX_BINARY_BYTES = 64 * 1024 * 1024;
var MAX_ROOT_CHAIN_STEPS = 16;
var MAX_METADATA_VERSION_JUMP2 = 1e4;
function isLoopbackHost(hostname3) {
  const host = hostname3.toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}
function normalizeReleaseOrigin(rawOrigin, allowHttpLoopback = false) {
  const trimmed = String(rawOrigin ?? "").trim();
  if (!trimmed) {
    throw new Error("Release origin cannot be empty.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid release origin: "${rawOrigin}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Release origin must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Release origin must not contain query parameters or fragments.");
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath !== "") {
    throw new Error(`Release origin must not contain a path: "${rawOrigin}".`);
  }
  const allowedHttp = allowHttpLoopback && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname);
  if (parsed.protocol !== "https:" && !allowedHttp) {
    throw new Error(`Insecure release origin "${rawOrigin}". HTTPS is required.`);
  }
  return parsed.origin;
}
function normalizeBasePath(rawBasePath) {
  if (!rawBasePath) return "";
  const cleaned = rawBasePath.trim().replace(/^\/+|\/+$/g, "");
  if (!cleaned) return "";
  const segments = cleaned.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !/^[a-zA-Z0-9._-]+$/.test(seg)) {
      throw new Error(`Invalid release basePath segment "${seg}".`);
    }
  }
  return `/${segments.join("/")}`;
}
function validateSafeRelativeTargetPath(relPath) {
  const trimmed = String(relPath ?? "").trim();
  if (!trimmed || trimmed.startsWith("/") || trimmed.includes("\\") || trimmed.includes("://")) {
    throw new Error(`Unsafe target path "${relPath}".`);
  }
  if (trimmed.includes("?") || trimmed.includes("#") || /[\r\n\0]/.test(trimmed)) {
    throw new Error(`Unsafe characters in target path "${relPath}".`);
  }
  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !/^[a-zA-Z0-9._-]+$/.test(seg)) {
      throw new Error(`Invalid target path segment "${seg}".`);
    }
  }
  return segments.join("/");
}
function defaultStderr(line) {
  process.stderr.write(`${line}
`);
}
function ensurePrivateConfigDir(dir) {
  const existed = fs4.existsSync(dir);
  fs4.mkdirSync(dir, { recursive: true, mode: 448 });
  if (!existed || path4.basename(dir) === "nooops") {
    try {
      fs4.chmodSync(dir, 448);
    } catch {
    }
  }
}
function trustedRootChainPath(trustPath) {
  return path4.join(path4.dirname(trustPath), "trusted-root-chain.json");
}
function persistTrustedRootChainAtomic(trustPath, chain) {
  const dir = path4.dirname(trustPath);
  ensurePrivateConfigDir(dir);
  const target = trustedRootChainPath(trustPath);
  const tmpPath = path4.join(dir, `.trusted-root-chain-${process.pid}-${crypto5.randomUUID()}.tmp`);
  try {
    fs4.writeFileSync(tmpPath, `${JSON.stringify(chain, null, 2)}
`, { mode: 384 });
    fs4.chmodSync(tmpPath, 384);
    fs4.renameSync(tmpPath, target);
  } finally {
    if (fs4.existsSync(tmpPath)) {
      fs4.rmSync(tmpPath, { force: true });
    }
  }
}
function loadTrustedRoot(trustPath, initialRoot) {
  if (fs4.existsSync(trustPath)) {
    const diskRoot = JSON.parse(fs4.readFileSync(trustPath, "utf8"));
    if (!initialRoot) {
      return diskRoot;
    }
    const diskVersion = diskRoot?.signed?.version;
    const initialVersion = initialRoot.signed.version;
    if (!Number.isInteger(diskVersion) || diskVersion < initialVersion) {
      return initialRoot;
    }
    if (diskVersion === initialVersion) {
      if (canonicalJson(diskRoot.signed) !== canonicalJson(initialRoot.signed)) {
        throw new Error(
          `Trusted root at "${trustPath}" conflicts with compiled-in root v${initialVersion}.`
        );
      }
      return diskRoot;
    }
    const chainFile = trustedRootChainPath(trustPath);
    if (!fs4.existsSync(chainFile)) {
      throw new Error(
        `Trusted root v${diskVersion} at "${trustPath}" is missing its verified rotation chain (${chainFile}).`
      );
    }
    const chain = JSON.parse(fs4.readFileSync(chainFile, "utf8"));
    if (!Array.isArray(chain) || chain.length === 0) {
      throw new Error(`Trusted root rotation chain at "${chainFile}" is invalid.`);
    }
    const verified = verifyRootRotation(initialRoot, chain, /* @__PURE__ */ new Date());
    if (verified.signed.version !== diskVersion || canonicalJson(verified.signed) !== canonicalJson(diskRoot.signed)) {
      throw new Error(
        `Trusted root v${diskVersion} at "${trustPath}" does not match its verified rotation chain.`
      );
    }
    return verified;
  }
  if (initialRoot) {
    return initialRoot;
  }
  throw new Error(`Trusted root file not found at "${trustPath}" and no initialRoot provided.`);
}
function updateStatePath(trustPath) {
  return path4.join(path4.dirname(trustPath), "update-state.json");
}
function loadUpdateState(trustPath) {
  const statePath = updateStatePath(trustPath);
  if (!fs4.existsSync(statePath)) return {};
  try {
    const parsed = JSON.parse(fs4.readFileSync(statePath, "utf8"));
    const minTimestampVersion = Number.isInteger(parsed?.timestampVersion) && parsed.timestampVersion >= 1 ? parsed.timestampVersion : void 0;
    const minTargetsVersion = Number.isInteger(parsed?.targetsVersion) && parsed.targetsVersion >= 1 ? parsed.targetsVersion : void 0;
    return { minTimestampVersion, minTargetsVersion };
  } catch {
    return {};
  }
}
function persistUpdateStateAtomic(trustPath, next) {
  const statePath = updateStatePath(trustPath);
  const dir = path4.dirname(statePath);
  ensurePrivateConfigDir(dir);
  const prev = loadUpdateState(trustPath);
  const payload = {
    timestampVersion: Math.max(prev.minTimestampVersion ?? 0, next.timestampVersion),
    targetsVersion: Math.max(prev.minTargetsVersion ?? 0, next.targetsVersion)
  };
  const tmpPath = path4.join(dir, `.update-state-${process.pid}-${crypto5.randomUUID()}.tmp`);
  try {
    fs4.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}
`, { mode: 384 });
    fs4.chmodSync(tmpPath, 384);
    fs4.renameSync(tmpPath, statePath);
  } finally {
    if (fs4.existsSync(tmpPath)) {
      fs4.rmSync(tmpPath, { force: true });
    }
  }
}
function persistTrustedRootAtomic(trustPath, root) {
  const dir = path4.dirname(trustPath);
  ensurePrivateConfigDir(dir);
  const tmpPath = path4.join(dir, `.trusted-root-${process.pid}-${crypto5.randomUUID()}.tmp`);
  try {
    fs4.writeFileSync(tmpPath, `${JSON.stringify(root, null, 2)}
`, { mode: 384 });
    fs4.chmodSync(tmpPath, 384);
    fs4.renameSync(tmpPath, trustPath);
  } finally {
    if (fs4.existsSync(tmpPath)) {
      fs4.rmSync(tmpPath, { force: true });
    }
  }
}
function isRedirectError(err) {
  if (!(err instanceof Error)) return false;
  const msg = `${err.message} ${err.cause instanceof Error ? err.cause.message : ""}`.toLowerCase();
  return msg.includes("redirect");
}
function isOfflineNetworkError(err) {
  if (isRedirectError(err)) return false;
  if (!(err instanceof Error)) return false;
  if (err.name === "AbortError" || err.name === "TimeoutError") return true;
  const code = err.code ?? err.cause?.code;
  if (code === "ECONNREFUSED" || code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "ETIMEDOUT" || code === "ECONNRESET" || code === "ENETUNREACH" || code === "EHOSTUNREACH" || code === "UND_ERR_CONNECT_TIMEOUT") {
    return true;
  }
  return err.name === "TypeError" && err.message.toLowerCase().includes("fetch failed");
}
async function fetchBoundedBytes(url, timeoutMs, fetchImpl, maxBytes) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let res;
    try {
      res = await fetchImpl(url, {
        method: "GET",
        redirect: "error",
        signal: controller.signal
      });
    } catch (err) {
      if (isRedirectError(err)) {
        throw new Error(`HTTP redirect rejected for ${url}`, { cause: err });
      }
      throw err;
    }
    if (res.status === 404) {
      return { status: 404, bytes: new Uint8Array(0) };
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} fetching ${url}`);
    }
    const contentLengthHeader = res.headers?.get?.("content-length");
    if (contentLengthHeader) {
      const declaredLen = Number(contentLengthHeader);
      if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
        controller.abort();
        throw new Error(`Response from ${url} exceeds maximum allowed size (${maxBytes} bytes).`);
      }
    }
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {
            });
            controller.abort();
            throw new Error(`Response from ${url} exceeds maximum allowed size (${maxBytes} bytes).`);
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const buf2 = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        buf2.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return { status: res.status, bytes: buf2 };
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new Error(`Response from ${url} exceeds maximum allowed size (${maxBytes} bytes).`);
    }
    return { status: res.status, bytes: buf };
  } finally {
    clearTimeout(timer);
  }
}
async function fetchRequiredJson(url, timeoutMs, fetchImpl) {
  const { status, bytes } = await fetchBoundedBytes(url, timeoutMs, fetchImpl, MAX_METADATA_BYTES);
  if (status === 404) {
    throw new Error(`HTTP 404 fetching ${url}`);
  }
  return JSON.parse(Buffer.from(bytes).toString("utf8"));
}
async function fetchOptionalJson(url, timeoutMs, fetchImpl) {
  const { status, bytes } = await fetchBoundedBytes(url, timeoutMs, fetchImpl, MAX_METADATA_BYTES);
  if (status === 404) {
    return null;
  }
  return JSON.parse(Buffer.from(bytes).toString("utf8"));
}
async function fetchRootChain(baseUrl, trustedRoot, timeoutMs, fetchImpl) {
  const latestRoot = await fetchRequiredJson(
    `${baseUrl}/root.json`,
    timeoutMs,
    fetchImpl
  );
  const latestVersion = latestRoot?.signed?.version;
  if (!Number.isSafeInteger(latestVersion) || latestVersion < 1) {
    throw new Error(`Invalid root version: ${String(latestVersion)}.`);
  }
  if (latestVersion - trustedRoot.signed.version > MAX_ROOT_CHAIN_STEPS) {
    throw new Error(
      `Root rotation chain exceeds maximum allowed steps (${MAX_ROOT_CHAIN_STEPS}).`
    );
  }
  if (latestVersion <= trustedRoot.signed.version + 1) {
    return { latestRoot, rootChain: [latestRoot] };
  }
  const chainBundle = await fetchOptionalJson(
    `${baseUrl}/root-chain.json`,
    timeoutMs,
    fetchImpl
  );
  if (chainBundle !== null) {
    if (!Array.isArray(chainBundle) || chainBundle.length === 0) {
      throw new Error("Invalid root-chain.json: expected a non-empty array of signed root metadata.");
    }
    if (chainBundle.length > MAX_ROOT_CHAIN_STEPS) {
      throw new Error(
        `Root rotation chain exceeds maximum allowed steps (${MAX_ROOT_CHAIN_STEPS}).`
      );
    }
    const typedChain = chainBundle;
    const tail = typedChain[typedChain.length - 1];
    if (!tail || typeof tail !== "object" || tail.signed?.version !== latestVersion) {
      throw new Error(
        `Root rotation chain truncation/mismatch rejected: root-chain.json ends at v${String(tail?.signed?.version)}, expected root.json v${latestVersion}.`
      );
    }
    if (hashMetadataEnvelope(tail) !== hashMetadataEnvelope(latestRoot)) {
      throw new Error("Root rotation chain mismatch: final entry of root-chain.json does not match root.json.");
    }
    const relevant = typedChain.filter(
      (entry) => Number.isInteger(entry?.signed?.version) && entry.signed.version > trustedRoot.signed.version
    );
    if (relevant.length === 0) {
      throw new Error("Root rotation chain contains no steps advancing beyond trusted root.");
    }
    return { latestRoot, rootChain: relevant };
  }
  const steps = [];
  for (let v = trustedRoot.signed.version + 1; v < latestVersion; v += 1) {
    const step = await fetchRequiredJson(
      `${baseUrl}/${v}.root.json`,
      timeoutMs,
      fetchImpl
    );
    steps.push(step);
  }
  steps.push(latestRoot);
  return { latestRoot, rootChain: steps };
}
function verifyMetadataBeforeDownload(opts) {
  const verifiedRoot = verifyRootRotation(opts.trustedRoot, opts.rootChain, opts.now);
  if (opts.latestRoot && (verifiedRoot.signed.version !== opts.latestRoot.signed?.version || canonicalJson(verifiedRoot.signed) !== canonicalJson(opts.latestRoot.signed))) {
    throw new Error(
      `Verified root v${verifiedRoot.signed.version} does not match fetched root.json v${String(opts.latestRoot.signed?.version)}.`
    );
  }
  if (!opts.timestamp?.signed || opts.timestamp.signed.type !== "timestamp") {
    throw new Error('Invalid timestamp metadata: expected type "timestamp".');
  }
  if (!Number.isInteger(opts.timestamp.signed.version) || opts.timestamp.signed.version < 1) {
    throw new Error(`Invalid timestamp version: ${String(opts.timestamp.signed.version)}.`);
  }
  if (opts.minTimestampVersion !== void 0 && opts.timestamp.signed.version < opts.minTimestampVersion) {
    throw new Error(
      `Timestamp version rollback rejected: v${opts.timestamp.signed.version} < v${opts.minTimestampVersion}.`
    );
  }
  if (opts.timestamp.signed.version - (opts.minTimestampVersion ?? 0) > MAX_METADATA_VERSION_JUMP2) {
    throw new Error(
      `Timestamp version jump rejected: v${opts.timestamp.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP2}) from v${opts.minTimestampVersion ?? 0}.`
    );
  }
  const tsExpiresMs = Date.parse(opts.timestamp.signed.expires);
  if (!Number.isFinite(tsExpiresMs) || tsExpiresMs <= opts.now.getTime()) {
    throw new Error(`TUF timestamp metadata expired at ${opts.timestamp.signed.expires}.`);
  }
  verifyThresholdSignatures(
    opts.timestamp,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.timestamp,
    "timestamp"
  );
  if (!opts.targets?.signed || opts.targets.signed.type !== "targets") {
    throw new Error('Invalid targets metadata: expected type "targets".');
  }
  if (!Number.isInteger(opts.targets.signed.version) || opts.targets.signed.version < 1) {
    throw new Error(`Invalid targets version: ${String(opts.targets.signed.version)}.`);
  }
  if (opts.minTargetsVersion !== void 0 && opts.targets.signed.version < opts.minTargetsVersion) {
    throw new Error(
      `Targets version rollback rejected: v${opts.targets.signed.version} < v${opts.minTargetsVersion}.`
    );
  }
  if (opts.targets.signed.version - (opts.minTargetsVersion ?? 0) > MAX_METADATA_VERSION_JUMP2) {
    throw new Error(
      `Targets version jump rejected: v${opts.targets.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP2}) from v${opts.minTargetsVersion ?? 0}.`
    );
  }
  const tgExpiresMs = Date.parse(opts.targets.signed.expires);
  if (!Number.isFinite(tgExpiresMs) || tgExpiresMs <= opts.now.getTime()) {
    throw new Error(`TUF targets metadata expired at ${opts.targets.signed.expires}.`);
  }
  verifyThresholdSignatures(
    opts.targets,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.targets,
    "targets"
  );
  if (opts.targets.signed.version !== opts.timestamp.signed.targetsVersion) {
    throw new Error(
      `Targets version mismatch: timestamp expects v${opts.timestamp.signed.targetsVersion}, got v${opts.targets.signed.version}.`
    );
  }
  if (hashMetadataEnvelope(opts.targets) !== opts.timestamp.signed.targetsSha256.toLowerCase()) {
    throw new Error("Targets metadata SHA-256 does not match signed timestamp.");
  }
  const targetInfo = opts.targets.signed.targets?.[opts.targetName];
  if (!targetInfo) {
    throw new Error(`Target "${opts.targetName}" not found in targets metadata.`);
  }
  if (compareSemver(targetInfo.version, opts.currentVersion) < 0) {
    throw new Error(
      `Version downgrade rejected for "${opts.targetName}": candidate ${targetInfo.version} < current ${opts.currentVersion}.`
    );
  }
  return { verifiedRoot, targetInfo };
}
async function checkForUpdate(opts) {
  const currentVersion = opts.currentVersion ?? CLI_VERSION;
  const targetName = opts.targetName ?? "cli.mjs";
  const timeoutMs = opts.timeoutMs ?? DEFAULT_BACKGROUND_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? /* @__PURE__ */ new Date();
  const stderr = opts.stderr ?? defaultStderr;
  const failOpenOffline = opts.failOpenOffline ?? true;
  const origin = normalizeReleaseOrigin(opts.releaseOrigin ?? DEFAULT_RELEASE_ORIGIN, opts.allowHttpLoopback);
  const baseUrl = `${origin}${normalizeBasePath(opts.basePath)}`;
  const trustedRoot = loadTrustedRoot(opts.trustPath, opts.initialRoot);
  let latestRoot;
  let rootChain;
  let timestamp;
  let targets;
  try {
    [{ latestRoot, rootChain }, timestamp, targets] = await Promise.all([
      fetchRootChain(baseUrl, trustedRoot, timeoutMs, fetchImpl),
      fetchRequiredJson(`${baseUrl}/timestamp.json`, timeoutMs, fetchImpl),
      fetchRequiredJson(`${baseUrl}/targets.json`, timeoutMs, fetchImpl)
    ]);
  } catch (err) {
    if (failOpenOffline && isOfflineNetworkError(err)) {
      return {
        status: "offline_skipped",
        currentVersion,
        reason: err instanceof Error ? err.message : String(err)
      };
    }
    throw err;
  }
  const { minTimestampVersion, minTargetsVersion } = loadUpdateState(opts.trustPath);
  const { verifiedRoot, targetInfo } = verifyMetadataBeforeDownload({
    trustedRoot,
    latestRoot,
    rootChain,
    timestamp,
    targets,
    targetName,
    currentVersion,
    now,
    minTimestampVersion,
    minTargetsVersion
  });
  if (!fs4.existsSync(opts.trustPath) || verifiedRoot.signed.version > trustedRoot.signed.version) {
    if (rootChain.length > 0 && verifiedRoot.signed.version > trustedRoot.signed.version) {
      persistTrustedRootChainAtomic(opts.trustPath, rootChain);
    }
    persistTrustedRootAtomic(opts.trustPath, verifiedRoot);
  }
  if (opts.persistState === true) {
    persistUpdateStateAtomic(opts.trustPath, {
      timestampVersion: timestamp.signed.version,
      targetsVersion: targets.signed.version
    });
  }
  const cmp = compareSemver(targetInfo.version, currentVersion);
  if (cmp > 0) {
    stderr(
      `[nooops] Update available: ${currentVersion} -> ${targetInfo.version}. Run "nooops update" to install.`
    );
    return {
      status: "update_available",
      currentVersion,
      latestVersion: targetInfo.version,
      targetInfo,
      verifiedRoot
    };
  }
  return {
    status: "up_to_date",
    currentVersion,
    latestVersion: targetInfo.version,
    verifiedRoot
  };
}
async function applyUpdate(opts) {
  const currentVersion = opts.currentVersion ?? CLI_VERSION;
  const targetName = opts.targetName ?? "cli.mjs";
  const timeoutMs = opts.timeoutMs ?? DEFAULT_EXPLICIT_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? /* @__PURE__ */ new Date();
  const stderr = opts.stderr ?? defaultStderr;
  const origin = normalizeReleaseOrigin(opts.releaseOrigin ?? DEFAULT_RELEASE_ORIGIN, opts.allowHttpLoopback);
  const baseUrl = `${origin}${normalizeBasePath(opts.basePath)}`;
  const trustedRoot = loadTrustedRoot(opts.trustPath, opts.initialRoot);
  const resolvedTargetPath = fs4.realpathSync(opts.targetPath);
  const targetStat = fs4.statSync(resolvedTargetPath);
  const existingMode = targetStat.mode & 511;
  const targetMode = (existingMode & 73) !== 0 ? existingMode : 493;
  const [{ latestRoot, rootChain }, timestamp, targets] = await Promise.all([
    fetchRootChain(baseUrl, trustedRoot, timeoutMs, fetchImpl),
    fetchRequiredJson(`${baseUrl}/timestamp.json`, timeoutMs, fetchImpl),
    fetchRequiredJson(`${baseUrl}/targets.json`, timeoutMs, fetchImpl)
  ]);
  const { minTimestampVersion, minTargetsVersion } = loadUpdateState(opts.trustPath);
  const { verifiedRoot: preVerifiedRoot, targetInfo: preTargetInfo } = verifyMetadataBeforeDownload({
    trustedRoot,
    latestRoot,
    rootChain,
    timestamp,
    targets,
    targetName,
    currentVersion,
    now,
    minTimestampVersion,
    minTargetsVersion
  });
  if (compareSemver(preTargetInfo.version, currentVersion) === 0 && !opts.force) {
    if (!fs4.existsSync(opts.trustPath) || preVerifiedRoot.signed.version > trustedRoot.signed.version) {
      if (rootChain.length > 0 && preVerifiedRoot.signed.version > trustedRoot.signed.version) {
        persistTrustedRootChainAtomic(opts.trustPath, rootChain);
      }
      persistTrustedRootAtomic(opts.trustPath, preVerifiedRoot);
    }
    persistUpdateStateAtomic(opts.trustPath, {
      timestampVersion: timestamp.signed.version,
      targetsVersion: targets.signed.version
    });
    stderr(`[nooops] Already on latest version ${currentVersion}.`);
    return {
      status: "up_to_date",
      version: currentVersion,
      targetPath: resolvedTargetPath,
      verifiedRoot: preVerifiedRoot
    };
  }
  const safeRelPath = validateSafeRelativeTargetPath(preTargetInfo.path);
  const { status, bytes } = await fetchBoundedBytes(
    `${baseUrl}/${safeRelPath}`,
    timeoutMs,
    fetchImpl,
    MAX_BINARY_BYTES
  );
  if (status === 404) {
    throw new Error(`Release artifact "${safeRelPath}" not found at ${baseUrl}.`);
  }
  let createdPrivateStaging = false;
  const stagingRoot = opts.stagingDir ? (() => {
    fs4.mkdirSync(opts.stagingDir, { recursive: true, mode: 448 });
    return opts.stagingDir;
  })() : (() => {
    createdPrivateStaging = true;
    const dir = fs4.mkdtempSync(path4.join(os2.tmpdir(), "nooops-update-"));
    fs4.chmodSync(dir, 448);
    return dir;
  })();
  const stagedFile = path4.join(stagingRoot, `candidate-${crypto5.randomUUID()}.bin`);
  const targetDir = path4.dirname(resolvedTargetPath);
  const backupPath = `${resolvedTargetPath}.prev`;
  const tmpBackupPath = path4.join(targetDir, `.nooops-backup-${process.pid}-${crypto5.randomUUID()}.tmp`);
  const tmpTargetPath = path4.join(targetDir, `.nooops-update-${process.pid}-${crypto5.randomUUID()}.tmp`);
  try {
    fs4.writeFileSync(stagedFile, bytes, { mode: 384 });
    fs4.chmodSync(stagedFile, 384);
    const stagedBytes = fs4.readFileSync(stagedFile);
    const { verifiedRoot, targetInfo } = verifyReleaseBundle({
      trustedRoot,
      rootChain,
      timestamp,
      targets,
      targetName,
      binaryBytes: stagedBytes,
      currentVersion,
      now,
      minTimestampVersion,
      minTargetsVersion
    });
    if (!fs4.existsSync(opts.trustPath) || verifiedRoot.signed.version > trustedRoot.signed.version) {
      persistTrustedRootAtomic(opts.trustPath, verifiedRoot);
    }
    persistUpdateStateAtomic(opts.trustPath, {
      timestampVersion: timestamp.signed.version,
      targetsVersion: targets.signed.version
    });
    fs4.copyFileSync(resolvedTargetPath, tmpBackupPath);
    fs4.chmodSync(tmpBackupPath, existingMode || 493);
    fs4.renameSync(tmpBackupPath, backupPath);
    fs4.writeFileSync(tmpTargetPath, stagedBytes, { mode: targetMode });
    fs4.chmodSync(tmpTargetPath, targetMode);
    fs4.renameSync(tmpTargetPath, resolvedTargetPath);
    stderr(`[nooops] Updated ${targetName}: ${currentVersion} -> ${targetInfo.version}`);
    return {
      status: "updated",
      previousVersion: currentVersion,
      newVersion: targetInfo.version,
      targetPath: resolvedTargetPath,
      backupPath,
      verifiedRoot
    };
  } finally {
    for (const f of [stagedFile, tmpBackupPath, tmpTargetPath]) {
      if (fs4.existsSync(f)) {
        fs4.rmSync(f, { force: true });
      }
    }
    if (createdPrivateStaging && fs4.existsSync(stagingRoot)) {
      fs4.rmSync(stagingRoot, { recursive: true, force: true });
    }
  }
}
function reexecUpdatedCli(targetPath, args, env = process.env, spawnImpl = spawnSync2) {
  if (env.NOOOPS_UPDATED === "1") {
    return {
      reexeced: false,
      reason: "already_reexeced",
      status: 0,
      signal: null
    };
  }
  const spawnOpts = {
    stdio: "inherit",
    env: {
      ...env,
      NOOOPS_UPDATED: "1"
    }
  };
  const result = spawnImpl(process.execPath, [targetPath, ...args], spawnOpts);
  if (result.error) {
    throw result.error;
  }
  return {
    reexeced: true,
    status: result.status ?? 1,
    signal: result.signal ?? null
  };
}
var AUTO_UPDATE_INTERVAL_MS = 6 * 60 * 60 * 1e3;
function shouldAutoUpdate(input) {
  const { cmd, env, targetPath } = input;
  if (!cmd || cmd === "update") return false;
  if (env.NOOOPS_NO_UPDATE === "1" || env.NOOOPS_UPDATE_ENABLED === "0" || env.NOOOPS_UPDATED === "1") return false;
  if (env.VITEST && env.NOOOPS_UPDATE_ENABLED !== "1") return false;
  if (env.SUDO_UID || env.SUDO_USER) return false;
  if (typeof process.getuid === "function" && process.getuid() === 0) return false;
  if (!targetPath || path4.basename(targetPath) !== "cli.mjs") return false;
  try {
    if (typeof process.getuid === "function") {
      const st = fs4.statSync(targetPath);
      if (st.uid !== process.getuid()) return false;
    }
    fs4.accessSync(targetPath, fs4.constants.W_OK);
    fs4.accessSync(path4.dirname(targetPath), fs4.constants.W_OK);
  } catch {
    return false;
  }
  const last = readAutoUpdateStamp(input.stampPath);
  if (last !== null && input.nowMs >= last && input.nowMs - last < AUTO_UPDATE_INTERVAL_MS) return false;
  return true;
}
function readAutoUpdateStamp(stampPath) {
  try {
    const parsed = JSON.parse(fs4.readFileSync(stampPath, "utf8"));
    return typeof parsed.checkedAt === "number" && Number.isFinite(parsed.checkedAt) ? parsed.checkedAt : null;
  } catch {
    return null;
  }
}
function writeAutoUpdateStamp(stampPath, nowMs) {
  const dir = path4.dirname(stampPath);
  let tmpPath = null;
  try {
    ensurePrivateConfigDir(dir);
    tmpPath = path4.join(dir, `.update-check-${process.pid}-${crypto5.randomUUID()}.tmp`);
    fs4.writeFileSync(tmpPath, `${JSON.stringify({ checkedAt: nowMs })}
`, { mode: 384 });
    fs4.chmodSync(tmpPath, 384);
    fs4.renameSync(tmpPath, stampPath);
  } catch {
  } finally {
    if (tmpPath && fs4.existsSync(tmpPath)) {
      try {
        fs4.rmSync(tmpPath, { force: true });
      } catch {
      }
    }
  }
}

// src/init.ts
import * as fs5 from "node:fs";
import * as path5 from "node:path";
var SCAN_FILES = [".env", ".env.local", ".env.development", ".env.production", "secrets.md"];
var KEY_PATTERNS = [
  { service: "anthropic", regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { service: "openai", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { service: "stripe", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { service: "github", regex: /\b(?:ghp_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { service: "resend", regex: /\bre_[A-Za-z0-9_]{20,}\b/ },
  { service: "tavily", regex: /\btvly-[A-Za-z0-9_-]{16,}\b/ },
  { service: "slack", regex: /\bxox[bpa]-[A-Za-z0-9-]{16,}\b/ },
  { service: "gemini", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { service: "aws", regex: /\bAKIA[0-9A-Z]{16}\b/ }
];
function maskValue(raw) {
  if (raw.length <= 10) return `${raw.slice(0, 3)}\u2026`;
  return `${raw.slice(0, 6)}\u2026${raw.slice(-4)}`;
}
function scanSecretFiles(rootDir) {
  const findings = [];
  for (const rel of SCAN_FILES) {
    const full = path5.join(rootDir, rel);
    let st;
    try {
      st = fs5.lstatSync(full);
    } catch {
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile()) continue;
    const lines = fs5.readFileSync(full, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*#/.test(line)) continue;
      for (const { service, regex } of KEY_PATTERNS) {
        const match = line.match(regex);
        if (!match) continue;
        const eqIdx = line.indexOf("=");
        const rawKeyName = eqIdx > 0 ? line.slice(0, eqIdx).replace(/^export\s+/, "").trim() : service.toUpperCase() + "_API_KEY";
        const keyName = sanitizeSingleLineText(rawKeyName).trim() || service.toUpperCase() + "_API_KEY";
        findings.push({
          file: rel,
          line: i + 1,
          keyName,
          maskedPreview: maskValue(match[0]),
          suggestedService: service
        });
        break;
      }
    }
  }
  return findings;
}
var HOOK_MARKER = "# nooops-pre-commit";
var PRE_COMMIT_SNIPPET = `${HOOK_MARKER}
if git diff --cached -U0 --diff-filter=ACM | grep -E '^\\+.*(sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16})' >/dev/null 2>&1; then
  echo "" >&2
  echo "  [NoOops] Commit blocked: a staged change looks like an API key." >&2
  echo "  Review the match. Remove any real key from the commit and store it in your vault." >&2
  echo "  (Bypass once with: git commit --no-verify)" >&2
  echo "" >&2
  exit 1
fi
`;
function isUncOrNetworkPath(raw) {
  return raw.startsWith("\\\\") || raw.startsWith("//") || /^\\\\\?\\unc\\/i.test(raw);
}
function isWithinDir(candidate, allowedParent) {
  const rel = path5.relative(allowedParent, candidate);
  return rel !== "" && !rel.startsWith("..") && !path5.isAbsolute(rel);
}
function lstatSafe(target) {
  try {
    return fs5.lstatSync(target);
  } catch {
    return null;
  }
}
function readSmallRegularFile(filePath, maxBytes = 65536) {
  if (isUncOrNetworkPath(filePath)) return null;
  const st = lstatSafe(filePath);
  if (!st || st.isSymbolicLink() || !st.isFile() || st.size < 0 || st.size > maxBytes) {
    return null;
  }
  const openFlags = process.platform === "win32" ? fs5.constants.O_RDONLY : fs5.constants.O_RDONLY | (fs5.constants.O_NOFOLLOW ?? 0);
  let fd = null;
  try {
    fd = fs5.openSync(filePath, openFlags);
    const fst = fs5.fstatSync(fd);
    if (!fst.isFile() || fst.size < 0 || fst.size > maxBytes) return null;
    if (fst.size === 0) return "";
    const buf = Buffer.alloc(fst.size);
    let offset = 0;
    while (offset < fst.size) {
      const n = fs5.readSync(fd, buf, offset, fst.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs5.closeSync(fd);
      } catch {
      }
    }
  }
}
function resolveValidatedGitDirs(worktreeRoot) {
  if (!worktreeRoot || isUncOrNetworkPath(worktreeRoot)) return null;
  const resolvedRoot = path5.resolve(worktreeRoot);
  if (isUncOrNetworkPath(resolvedRoot)) return null;
  const dotGit = path5.join(resolvedRoot, ".git");
  const stat = lstatSafe(dotGit);
  if (!stat || stat.isSymbolicLink()) return null;
  if (stat.isDirectory()) {
    const commonDirFile2 = path5.join(dotGit, "commondir");
    const commonFileStat = lstatSafe(commonDirFile2);
    if (commonFileStat) {
      if (commonFileStat.isSymbolicLink() || !commonFileStat.isFile()) return null;
      const rawCommon2 = readSmallRegularFile(commonDirFile2);
      if (rawCommon2 === null) return null;
      const trimmedCommon2 = rawCommon2.trim();
      if (!trimmedCommon2 || isUncOrNetworkPath(trimmedCommon2) || /[\r\n\0]/.test(trimmedCommon2)) {
        return null;
      }
      const commonDir2 = path5.resolve(dotGit, trimmedCommon2);
      if (isUncOrNetworkPath(commonDir2)) return null;
      let realRoot2;
      let realCommon;
      try {
        realRoot2 = fs5.realpathSync(resolvedRoot);
        const cs = lstatSafe(commonDir2);
        if (!cs || cs.isSymbolicLink() || !cs.isDirectory()) return null;
        realCommon = fs5.realpathSync(commonDir2);
      } catch {
        return null;
      }
      if (realCommon !== path5.join(realRoot2, ".git") && !isWithinDir(realCommon, realRoot2)) {
        return null;
      }
      return { gitDir: dotGit, commonDir: commonDir2 };
    }
    return { gitDir: dotGit, commonDir: dotGit };
  }
  if (!stat.isFile()) return null;
  const rawDotGit = readSmallRegularFile(dotGit);
  if (!rawDotGit) return null;
  const m = /^gitdir:\s*(.+)$/im.exec(rawDotGit);
  if (!m) return null;
  const rawGitDir = m[1].trim();
  if (!rawGitDir || isUncOrNetworkPath(rawGitDir) || /[\r\n\0]/.test(rawGitDir)) {
    return null;
  }
  const gitDir = path5.resolve(resolvedRoot, rawGitDir);
  if (isUncOrNetworkPath(gitDir)) return null;
  const gitDirStat = lstatSafe(gitDir);
  if (!gitDirStat || gitDirStat.isSymbolicLink() || !gitDirStat.isDirectory()) return null;
  let realRoot;
  let realDotGit;
  let realGitDir;
  try {
    realRoot = fs5.realpathSync(resolvedRoot);
    realDotGit = fs5.realpathSync(dotGit);
    realGitDir = fs5.realpathSync(gitDir);
  } catch {
    return null;
  }
  if (isWithinDir(realGitDir, realRoot)) {
    let commonDir2 = gitDir;
    const commonDirFile2 = path5.join(gitDir, "commondir");
    const commonFileStat = lstatSafe(commonDirFile2);
    if (commonFileStat) {
      if (commonFileStat.isSymbolicLink() || !commonFileStat.isFile()) return null;
      const rawCommon2 = readSmallRegularFile(commonDirFile2);
      if (rawCommon2 === null) return null;
      const trimmedCommon2 = rawCommon2.trim();
      if (!trimmedCommon2 || isUncOrNetworkPath(trimmedCommon2) || /[\r\n\0]/.test(trimmedCommon2)) {
        return null;
      }
      commonDir2 = path5.resolve(gitDir, trimmedCommon2);
      if (isUncOrNetworkPath(commonDir2)) return null;
      const commonDirStat2 = lstatSafe(commonDir2);
      if (!commonDirStat2 || commonDirStat2.isSymbolicLink() || !commonDirStat2.isDirectory()) return null;
      let realCommonDir2;
      try {
        realCommonDir2 = fs5.realpathSync(commonDir2);
      } catch {
        return null;
      }
      if (!isWithinDir(realCommonDir2, realRoot)) return null;
    }
    return { gitDir, commonDir: commonDir2 };
  }
  const commonDirFile = path5.join(gitDir, "commondir");
  const rawCommon = readSmallRegularFile(commonDirFile);
  if (rawCommon === null) return null;
  const trimmedCommon = rawCommon.trim();
  if (!trimmedCommon || isUncOrNetworkPath(trimmedCommon) || /[\r\n\0]/.test(trimmedCommon)) {
    return null;
  }
  const commonDir = path5.resolve(gitDir, trimmedCommon);
  if (isUncOrNetworkPath(commonDir)) return null;
  const commonDirStat = lstatSafe(commonDir);
  if (!commonDirStat || commonDirStat.isSymbolicLink() || !commonDirStat.isDirectory()) return null;
  let realCommonDir;
  try {
    realCommonDir = fs5.realpathSync(commonDir);
  } catch {
    return null;
  }
  const worktreeName = path5.basename(realGitDir);
  if (!worktreeName || worktreeName === "." || worktreeName === ".." || path5.dirname(realGitDir) !== path5.join(realCommonDir, "worktrees")) {
    return null;
  }
  const backPointerFile = path5.join(gitDir, "gitdir");
  const rawBackPointer = readSmallRegularFile(backPointerFile);
  if (!rawBackPointer) return null;
  const trimmedBackPointer = rawBackPointer.trim();
  if (!trimmedBackPointer || isUncOrNetworkPath(trimmedBackPointer) || /[\r\n\0]/.test(trimmedBackPointer)) {
    return null;
  }
  const resolvedBackPointer = path5.resolve(gitDir, trimmedBackPointer);
  const backPointerStat = lstatSafe(resolvedBackPointer);
  if (!backPointerStat || backPointerStat.isSymbolicLink() || !backPointerStat.isFile()) {
    return null;
  }
  let realBackPointer;
  try {
    realBackPointer = fs5.realpathSync(resolvedBackPointer);
  } catch {
    return null;
  }
  if (realBackPointer !== realDotGit) {
    return null;
  }
  return { gitDir, commonDir };
}
function resolveGitHooksDir(rootDir) {
  const dirs = resolveValidatedGitDirs(rootDir);
  if (!dirs) return null;
  const hooksDir = path5.join(dirs.commonDir, "hooks");
  const hooksStat = lstatSafe(hooksDir);
  if (hooksStat && (hooksStat.isSymbolicLink() || !hooksStat.isDirectory())) {
    return null;
  }
  return hooksDir;
}
function installPreCommitHook(rootDir) {
  const hooksDir = resolveGitHooksDir(rootDir);
  if (!hooksDir) return { status: "no_git" };
  fs5.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path5.join(hooksDir, "pre-commit");
  const hookStat = lstatSafe(hookPath);
  if (hookStat) {
    if (hookStat.isSymbolicLink() || !hookStat.isFile()) {
      throw new Error(`Refusing to modify non-regular or symlinked pre-commit hook: ${hookPath}`);
    }
    const existing = fs5.readFileSync(hookPath, "utf8");
    if (existing.includes(HOOK_MARKER)) {
      return { status: "already_installed", hookPath };
    }
    fs5.writeFileSync(hookPath, `${existing.trimEnd()}

${PRE_COMMIT_SNIPPET}`, { mode: 493 });
    fs5.chmodSync(hookPath, 493);
    return { status: "installed", hookPath };
  }
  fs5.writeFileSync(hookPath, `#!/bin/sh

${PRE_COMMIT_SNIPPET}`, { mode: 493 });
  fs5.chmodSync(hookPath, 493);
  return { status: "installed", hookPath };
}

// src/embedded-root.ts
var EMBEDDED_ROOT = {
  "signed": {
    "type": "root",
    "version": 1,
    "expires": "2027-12-15T19:21:20.962Z",
    "keys": {
      "ee6c2c62a143c51f": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEARnvMgsZUZ4OS2qqOEMcez5i9Z/fP1YXsUeNpAKZS2xw=\n-----END PUBLIC KEY-----\n",
      "cbcdb9a89e2e40e7": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAFOdkoaN+yjgiMudfHEsHTeM3EBL/L82wcgf5bqR700k=\n-----END PUBLIC KEY-----\n",
      "876e2f6cee8fcd92": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAIhEwJRexu+xJ61FyQ5G8A7SKrqT4RFFRv5H/jj3fTRM=\n-----END PUBLIC KEY-----\n",
      "d00326381980b990": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAXwPTZSC0SKNFvyfAY+PBJqeMEQMVzV/StqEXPJpVa3A=\n-----END PUBLIC KEY-----\n",
      "18f2d2b3acccbbcb": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAgqCY1NmwKeKegHgo+riVp6CmdJDoEQrJCozjeGdSx7w=\n-----END PUBLIC KEY-----\n",
      "c492fc34b24ce3eb": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAHW8rBTcRtcqWQzob3pLLMGT3RECBduidbzSrsRNABDg=\n-----END PUBLIC KEY-----\n",
      "929cfc99e8504559": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAKOUsFYicaL8Z9AJl8g/YQaGfUxdH9YRquUvBN3qdo9U=\n-----END PUBLIC KEY-----\n"
    },
    "roles": {
      "root": {
        "keyids": [
          "ee6c2c62a143c51f",
          "cbcdb9a89e2e40e7",
          "876e2f6cee8fcd92"
        ],
        "threshold": 2
      },
      "targets": {
        "keyids": [
          "d00326381980b990",
          "18f2d2b3acccbbcb",
          "c492fc34b24ce3eb"
        ],
        "threshold": 2
      },
      "timestamp": {
        "keyids": [
          "929cfc99e8504559"
        ],
        "threshold": 1
      }
    }
  },
  "signatures": [
    {
      "keyid": "ee6c2c62a143c51f",
      "sig": "Gc6BKGBM2X2w1oNDZNId1vMBflv/NjPVKiyc12Cd1uD7NS63NEyMhj8J+MASTVCHrqFtQeW1FVnG+AWr9+R3Aw=="
    },
    {
      "keyid": "cbcdb9a89e2e40e7",
      "sig": "jHs96FwKzGKO0PZghgwDthwvb1KzKX2q8jm+x+Ll8WQB5B0IWPsD+JI5BAY8XiHgss4+Z/n9PxtV+Tqw3HEUDQ=="
    },
    {
      "keyid": "876e2f6cee8fcd92",
      "sig": "pgPMhiTKV8Bkj0DyaGZRd86ce1/Eblm8NxHpjhqWWnBApqMm6rVLNl9W76UUQVfJKe2g83ybEt6PGcRPD5XfCw=="
    }
  ]
};

// src/setup.ts
import * as crypto6 from "node:crypto";
import * as fs6 from "node:fs";
import * as os3 from "node:os";
import * as path6 from "node:path";
var INDIVIDUAL_SETUP_AGENTS = [
  "claude-code",
  "cursor",
  "codex",
  "opencode"
];
var SUPPORTED_SETUP_AGENTS = [
  ...INDIVIDUAL_SETUP_AGENTS,
  "all"
];
var CODEX_MANAGED_BEGIN = "# BEGIN NOOOPS MANAGED";
var CODEX_MANAGED_END = "# END NOOOPS MANAGED";
var SETUP_STATE_FILENAME = "setup-state.json";
var MCP_SERVER_NAME_RE = /^[A-Za-z0-9_-]+$/;
var FORBIDDEN_JSON_KEYS = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
var NOOOPS_CURSOR_RULE_MDC = `---
description: Use NoOops MCP tools for external API calls without reading raw API keys
globs:
alwaysApply: true
---

# NoOops Credential Broker

Never read \`.env\`, \`secrets.md\`, or ask the user for raw API keys.
Only perform actions the user requested. Do not print or share device tokens.

When calling external APIs (OpenAI, GitHub, Stripe, Resend, Cloudflare, or any vaulted service):
1. Check active scope and saved grants with \`nooops_status\`.
2. Switch repo/environment scope if needed with \`nooops_use\`.
3. Make API calls with \`nooops_call\`.
`;
function validateMcpServerName(name) {
  if (typeof name !== "string" || !MCP_SERVER_NAME_RE.test(name) || FORBIDDEN_JSON_KEYS.has(name)) {
    throw new Error(`Invalid MCP server name "${String(name)}". Expected /^[A-Za-z0-9_-]+$/.`);
  }
  return name;
}
function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function escapeTomlString(value) {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\x08/g, "\\b").replace(/\f/g, "\\f").replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t").replace(/[\x00-\x1f\x7f]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
function lstatOrNull(targetPath) {
  try {
    return fs6.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}
function ensureNonSymlinkParentDirs(filePath, rootDir, createDirs, dirMode) {
  const resolvedRoot = path6.resolve(rootDir);
  const rootStat = lstatOrNull(resolvedRoot);
  if (rootStat) {
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory root path: ${resolvedRoot}`);
    }
  } else if (createDirs) {
    fs6.mkdirSync(resolvedRoot, { recursive: true, ...dirMode !== void 0 ? { mode: dirMode } : {} });
    const createdRootStat = lstatOrNull(resolvedRoot);
    if (!createdRootStat || createdRootStat.isSymbolicLink() || !createdRootStat.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory root path: ${resolvedRoot}`);
    }
  }
  const resolvedFile = path6.resolve(filePath);
  const rel = path6.relative(resolvedRoot, resolvedFile);
  if (!rel || rel.startsWith("..") || path6.isAbsolute(rel)) {
    throw new Error(`Target path "${filePath}" escapes root directory "${resolvedRoot}".`);
  }
  const parts = rel.split(path6.sep);
  let cursor = resolvedRoot;
  for (let i = 0; i < parts.length - 1; i++) {
    cursor = path6.join(cursor, parts[i]);
    const st = lstatOrNull(cursor);
    if (st) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing to write agent config inside symlinked or non-directory parent: ${cursor}`);
      }
    } else if (createDirs) {
      fs6.mkdirSync(cursor, dirMode !== void 0 ? { mode: dirMode } : void 0);
      const after = lstatOrNull(cursor);
      if (!after || after.isSymbolicLink() || !after.isDirectory()) {
        throw new Error(`Refusing to write agent config inside symlinked or non-directory parent: ${cursor}`);
      }
    }
  }
  const targetStat = lstatOrNull(resolvedFile);
  if (targetStat && (targetStat.isSymbolicLink() || !targetStat.isFile())) {
    throw new Error(`Refusing to overwrite symlink or non-regular file: ${filePath}`);
  }
}
function writeTextAtomic(filePath, content, mode, rootDir, dirMode) {
  if (rootDir !== void 0) {
    ensureNonSymlinkParentDirs(filePath, rootDir, true, dirMode);
  } else {
    const dir = path6.dirname(filePath);
    const dirStat = lstatOrNull(dir);
    if (dirStat && (dirStat.isSymbolicLink() || !dirStat.isDirectory())) {
      throw new Error(`Refusing to write inside symlinked or non-directory parent: ${dir}`);
    }
    const existingStat = lstatOrNull(filePath);
    if (existingStat && (existingStat.isSymbolicLink() || !existingStat.isFile())) {
      throw new Error(`Refusing to overwrite symlink: ${filePath}`);
    }
    fs6.mkdirSync(dir, { recursive: true, mode: dirMode ?? 448 });
  }
  let targetMode = mode;
  if (targetMode === void 0 && fs6.existsSync(filePath)) {
    try {
      targetMode = fs6.lstatSync(filePath).mode & 511;
    } catch {
    }
  }
  if (targetMode === void 0) {
    targetMode = 384;
  }
  const tmp = `${filePath}.tmp.${process.pid}.${crypto6.randomBytes(4).toString("hex")}`;
  try {
    fs6.writeFileSync(tmp, content, { encoding: "utf8", mode: targetMode });
    fs6.chmodSync(tmp, targetMode);
    fs6.renameSync(tmp, filePath);
  } finally {
    if (fs6.existsSync(tmp)) {
      fs6.rmSync(tmp, { force: true });
    }
  }
}
function readManifest(configDir) {
  const manifestPath = path6.join(configDir, SETUP_STATE_FILENAME);
  if (!fs6.existsSync(manifestPath)) {
    return {
      version: 1,
      createdFiles: [],
      patchedJson: {},
      patchedToml: {}
    };
  }
  const parsed = JSON.parse(fs6.readFileSync(manifestPath, "utf8"));
  return {
    version: 1,
    createdFiles: Array.isArray(parsed.createdFiles) ? parsed.createdFiles.filter((p) => typeof p === "string") : [],
    patchedJson: parsed.patchedJson && typeof parsed.patchedJson === "object" && !Array.isArray(parsed.patchedJson) ? parsed.patchedJson : {},
    patchedToml: parsed.patchedToml && typeof parsed.patchedToml === "object" && !Array.isArray(parsed.patchedToml) ? parsed.patchedToml : {}
  };
}
function writeManifest(configDir, manifest) {
  const manifestPath = path6.join(configDir, SETUP_STATE_FILENAME);
  writeTextAtomic(manifestPath, JSON.stringify(manifest, null, 2) + "\n", 384, configDir, 448);
}
function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function readJsonObjectOrThrow(filePath) {
  const raw = fs6.readFileSync(filePath, "utf8");
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Refusing to modify malformed JSON config at ${filePath}: ${detail}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Refusing to modify JSON config at ${filePath}: expected a top-level object.`);
  }
  return parsed;
}
function assertSafeKeyPath(keyPath) {
  if (!Array.isArray(keyPath) || keyPath.length === 0) {
    throw new Error("Invalid empty JSON key path.");
  }
  for (const segment of keyPath) {
    if (typeof segment !== "string" || !segment || FORBIDDEN_JSON_KEYS.has(segment)) {
      throw new Error(`Forbidden JSON key path segment "${String(segment)}".`);
    }
  }
}
function setNestedJsonKey(root, keyPath, value) {
  assertSafeKeyPath(keyPath);
  let cursor = root;
  for (let i = 0; i < keyPath.length - 1; i++) {
    const segment = keyPath[i];
    const existing = Object.prototype.hasOwnProperty.call(cursor, segment) ? cursor[segment] : void 0;
    if (!isPlainObject(existing)) {
      cursor[segment] = {};
    }
    cursor = cursor[segment];
  }
  cursor[keyPath[keyPath.length - 1]] = value;
}
function inspectNestedJsonKey(root, keyPath) {
  assertSafeKeyPath(keyPath);
  let cursor = root;
  for (let i = 0; i < keyPath.length - 1; i++) {
    const segment = keyPath[i];
    if (!Object.prototype.hasOwnProperty.call(cursor, segment) || !isPlainObject(cursor[segment])) {
      return { hadPrevious: false, hadParent: false };
    }
    cursor = cursor[segment];
  }
  const leaf = keyPath[keyPath.length - 1];
  if (Object.prototype.hasOwnProperty.call(cursor, leaf)) {
    return {
      hadPrevious: true,
      previousValue: cursor[leaf],
      hadParent: true
    };
  }
  return { hadPrevious: false, hadParent: true };
}
function deleteNestedJsonKey(root, keyPath, pruneEmptyParent) {
  assertSafeKeyPath(keyPath);
  const parents = [];
  let cursor = root;
  for (let i = 0; i < keyPath.length - 1; i++) {
    const segment = keyPath[i];
    if (!Object.prototype.hasOwnProperty.call(cursor, segment)) {
      return;
    }
    const next = cursor[segment];
    if (!isPlainObject(next)) {
      return;
    }
    parents.push({ obj: cursor, key: segment });
    cursor = next;
  }
  const leaf = keyPath[keyPath.length - 1];
  if (Object.prototype.hasOwnProperty.call(cursor, leaf)) {
    delete cursor[leaf];
  }
  if (pruneEmptyParent) {
    for (let i = parents.length - 1; i >= 0; i--) {
      const { obj, key } = parents[i];
      const child = Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : void 0;
      if (isPlainObject(child) && Object.keys(child).length === 0) {
        delete obj[key];
      } else {
        break;
      }
    }
  }
}
function detectInstalledAgents(homeDir) {
  const detected = [];
  if (fs6.existsSync(path6.join(homeDir, ".claude")) || fs6.existsSync(path6.join(homeDir, ".claude.json"))) {
    detected.push("claude-code");
  }
  if (fs6.existsSync(path6.join(homeDir, ".cursor"))) {
    detected.push("cursor");
  }
  if (fs6.existsSync(path6.join(homeDir, ".codex"))) {
    detected.push("codex");
  }
  if (fs6.existsSync(path6.join(homeDir, ".config", "opencode"))) {
    detected.push("opencode");
  }
  return detected;
}
function resolveSetupAgents(agent, homeDir) {
  if (agent === void 0) {
    const detected = detectInstalledAgents(homeDir);
    return detected.length > 0 ? detected : ["claude-code"];
  }
  const normalized = agent.trim().toLowerCase();
  if (normalized === "all") {
    return [...INDIVIDUAL_SETUP_AGENTS];
  }
  if (INDIVIDUAL_SETUP_AGENTS.includes(normalized)) {
    return [normalized];
  }
  throw new Error(
    `Unknown agent "${agent}". Expected one of: ${SUPPORTED_SETUP_AGENTS.join(", ")}.`
  );
}
function upsertCodexConfigToml(existing, command, args, mcpServerName = "nooops") {
  const safeName = validateMcpServerName(mcpServerName);
  const block = [
    CODEX_MANAGED_BEGIN,
    `[mcp_servers.${safeName}]`,
    `command = "${escapeTomlString(command)}"`,
    `args = [${args.map((a) => `"${escapeTomlString(a)}"`).join(", ")}]`,
    CODEX_MANAGED_END
  ].join("\n");
  const beginCount = (existing.match(new RegExp(`^[ \\t]*${escapeRegExp(CODEX_MANAGED_BEGIN)}[ \\t]*$`, "gm")) ?? []).length;
  const endCount = (existing.match(new RegExp(`^[ \\t]*${escapeRegExp(CODEX_MANAGED_END)}[ \\t]*$`, "gm")) ?? []).length;
  if (beginCount !== endCount || beginCount > 1) {
    throw new Error("Malformed Codex config: unbalanced NoOops managed markers.");
  }
  const managedRe = new RegExp(
    `^[ \\t]*${escapeRegExp(CODEX_MANAGED_BEGIN)}[\\s\\S]*?^[ \\t]*${escapeRegExp(CODEX_MANAGED_END)}[ \\t]*$`,
    "m"
  );
  if (managedRe.test(existing)) {
    return existing.replace(managedRe, () => block);
  }
  const sectionRe = new RegExp(
    `^[ \\t]*\\[mcp_servers\\.${escapeRegExp(safeName)}\\][ \\t]*(?:\\r?\\n[\\s\\S]*?(?=\\r?\\n[ \\t]*\\[|$)|$)`,
    "m"
  );
  if (sectionRe.test(existing)) {
    return existing.replace(sectionRe, () => block);
  }
  const trimmed = existing.trimEnd();
  return trimmed ? `${trimmed}

${block}
` : `${block}
`;
}
function removeCodexManagedBlock(existing) {
  const managedBlockRe = new RegExp(
    `(?:\\r?\\n){0,2}^[ \\t]*${escapeRegExp(CODEX_MANAGED_BEGIN)}[\\s\\S]*?^[ \\t]*${escapeRegExp(CODEX_MANAGED_END)}[ \\t]*(?:\\r?\\n)?`,
    "m"
  );
  if (!managedBlockRe.test(existing)) {
    return existing;
  }
  const replaced = existing.replace(managedBlockRe, (match) => {
    const startsWithNewline = /^\r?\n/.test(match);
    const endsWithNewline = /\r?\n$/.test(match);
    if (startsWithNewline && endsWithNewline) {
      return "\n";
    }
    return "";
  });
  return replaced.replace(/^\r?\n+/, "");
}
function runAgentSetup(opts) {
  const agents = resolveSetupAgents(opts.agent, opts.homeDir);
  const dryRun = Boolean(opts.dryRun);
  const command = opts.command ?? "nooops";
  const args = opts.args ?? ["mcp"];
  const mcpServerName = validateMcpServerName(opts.mcpServerName ?? "nooops");
  const planned = [];
  for (const agent of agents) {
    if (agent === "claude-code") {
      const claudeSkillPath = path6.join(opts.homeDir, ".claude", "skills", "nooops", "SKILL.md");
      planned.push({
        action: {
          agent,
          filePath: claudeSkillPath,
          kind: "skill",
          operation: fs6.existsSync(claudeSkillPath) ? "update" : "create",
          description: "Write NoOops skill for Claude Code"
        },
        writeType: "file",
        content: opts.skillMarkdown
      });
      const universalSkillPath = path6.join(opts.homeDir, ".agents", "skills", "nooops", "SKILL.md");
      planned.push({
        action: {
          agent,
          filePath: universalSkillPath,
          kind: "skill",
          operation: fs6.existsSync(universalSkillPath) ? "update" : "create",
          description: "Write universal NoOops agent skill"
        },
        writeType: "file",
        content: opts.skillMarkdown
      });
      const claudeCfgPath = path6.join(opts.homeDir, ".claude.json");
      planned.push({
        action: {
          agent,
          filePath: claudeCfgPath,
          kind: "mcp-json",
          operation: fs6.existsSync(claudeCfgPath) ? "update" : "create",
          description: `Set mcpServers.${mcpServerName} stdio entry`
        },
        writeType: "json",
        keyPath: ["mcpServers", mcpServerName],
        jsonValue: { type: "stdio", command, args }
      });
    } else if (agent === "cursor") {
      const cursorMcpPath = path6.join(opts.homeDir, ".cursor", "mcp.json");
      planned.push({
        action: {
          agent,
          filePath: cursorMcpPath,
          kind: "mcp-json",
          operation: fs6.existsSync(cursorMcpPath) ? "update" : "create",
          description: `Set mcpServers.${mcpServerName} entry for Cursor`
        },
        writeType: "json",
        keyPath: ["mcpServers", mcpServerName],
        jsonValue: { command, args }
      });
      const cursorRulePath = path6.join(opts.homeDir, ".cursor", "rules", "nooops.mdc");
      planned.push({
        action: {
          agent,
          filePath: cursorRulePath,
          kind: "rule",
          operation: fs6.existsSync(cursorRulePath) ? "update" : "create",
          description: "Write NoOops rule for Cursor"
        },
        writeType: "file",
        content: NOOOPS_CURSOR_RULE_MDC
      });
    } else if (agent === "codex") {
      const codexSkillPath = path6.join(opts.homeDir, ".codex", "skills", "nooops", "SKILL.md");
      planned.push({
        action: {
          agent,
          filePath: codexSkillPath,
          kind: "skill",
          operation: fs6.existsSync(codexSkillPath) ? "update" : "create",
          description: "Write NoOops skill for Codex"
        },
        writeType: "file",
        content: opts.skillMarkdown
      });
      const codexTomlPath = path6.join(opts.homeDir, ".codex", "config.toml");
      planned.push({
        action: {
          agent,
          filePath: codexTomlPath,
          kind: "mcp-toml",
          operation: fs6.existsSync(codexTomlPath) ? "update" : "create",
          description: `Upsert managed [mcp_servers.${mcpServerName}] block`
        },
        writeType: "toml",
        mcpServerName
      });
    } else if (agent === "opencode") {
      const opencodeCfgPath = path6.join(opts.homeDir, ".config", "opencode", "opencode.json");
      planned.push({
        action: {
          agent,
          filePath: opencodeCfgPath,
          kind: "mcp-json",
          operation: fs6.existsSync(opencodeCfgPath) ? "update" : "create",
          description: `Set mcp.${mcpServerName} local server entry for OpenCode`
        },
        writeType: "json",
        keyPath: ["mcp", mcpServerName],
        jsonValue: { type: "local", command: [command, ...args], enabled: true }
      });
    }
  }
  const actions = planned.map((p) => p.action);
  if (dryRun) {
    return {
      agents,
      actions,
      written: [],
      dryRun: true
    };
  }
  const preloadedJson = /* @__PURE__ */ new Map();
  for (const item of planned) {
    ensureNonSymlinkParentDirs(item.action.filePath, opts.homeDir, false);
    if (item.writeType === "json" && fs6.existsSync(item.action.filePath)) {
      preloadedJson.set(item.action.filePath, readJsonObjectOrThrow(item.action.filePath));
    }
  }
  ensureNonSymlinkParentDirs(path6.join(opts.configDir, SETUP_STATE_FILENAME), opts.configDir, false, 448);
  const manifest = readManifest(opts.configDir);
  const createdSet = new Set(manifest.createdFiles);
  for (const item of planned) {
    const filePath = item.action.filePath;
    if (item.writeType === "file") {
      if (!fs6.existsSync(filePath) && !createdSet.has(filePath)) {
        createdSet.add(filePath);
        manifest.createdFiles.push(filePath);
      }
    } else if (item.writeType === "json") {
      if (!Object.prototype.hasOwnProperty.call(manifest.patchedJson, filePath)) {
        const existingObj = preloadedJson.get(filePath);
        const keyPath = item.keyPath;
        if (existingObj) {
          const prev = inspectNestedJsonKey(existingObj, keyPath);
          manifest.patchedJson[filePath] = {
            existedBefore: true,
            keyPath: [...keyPath],
            hadPrevious: prev.hadPrevious,
            ...prev.hadPrevious ? { previousValue: prev.previousValue } : {},
            hadParent: prev.hadParent
          };
        } else {
          manifest.patchedJson[filePath] = {
            existedBefore: false,
            keyPath: [...keyPath],
            hadPrevious: false,
            hadParent: false
          };
        }
      }
    } else if (item.writeType === "toml") {
      if (!Object.prototype.hasOwnProperty.call(manifest.patchedToml, filePath)) {
        manifest.patchedToml[filePath] = {
          existedBefore: fs6.existsSync(filePath)
        };
      }
    }
  }
  writeManifest(opts.configDir, manifest);
  const written = [];
  for (const item of planned) {
    const filePath = item.action.filePath;
    if (item.writeType === "file") {
      writeTextAtomic(filePath, item.content, void 0, opts.homeDir);
      written.push(filePath);
    } else if (item.writeType === "json") {
      const obj = preloadedJson.get(filePath) ?? {};
      setNestedJsonKey(obj, item.keyPath, item.jsonValue);
      preloadedJson.set(filePath, obj);
      writeTextAtomic(filePath, JSON.stringify(obj, null, 2) + "\n", void 0, opts.homeDir);
      written.push(filePath);
    } else if (item.writeType === "toml") {
      ensureNonSymlinkParentDirs(filePath, opts.homeDir, false);
      const prev = fs6.existsSync(filePath) ? fs6.readFileSync(filePath, "utf8") : "";
      const next = upsertCodexConfigToml(prev, command, args, item.mcpServerName);
      writeTextAtomic(filePath, next, void 0, opts.homeDir);
      written.push(filePath);
    }
  }
  return {
    agents,
    actions,
    written,
    dryRun: false
  };
}
function isAllowedNonSymlinkTarget(filePath, allowedSet, resolvedHome) {
  const resolved = path6.resolve(filePath);
  if (!allowedSet.has(resolved)) {
    return false;
  }
  const rel = path6.relative(resolvedHome, resolved);
  if (!rel || rel.startsWith("..") || path6.isAbsolute(rel)) {
    return false;
  }
  const parts = rel.split(path6.sep);
  let cursor = resolvedHome;
  for (let i = 0; i < parts.length; i++) {
    cursor = path6.join(cursor, parts[i]);
    let st;
    try {
      st = fs6.lstatSync(cursor);
    } catch {
      return false;
    }
    if (st.isSymbolicLink()) {
      return false;
    }
    if (i < parts.length - 1) {
      if (!st.isDirectory()) return false;
    } else {
      if (!st.isFile()) return false;
    }
  }
  return true;
}
function isAllowedRestoreKeyPath(keyPath) {
  return Array.isArray(keyPath) && keyPath.length === 2 && (keyPath[0] === "mcpServers" && keyPath[1] === "nooops" || keyPath[0] === "mcp" && keyPath[1] === "nooops");
}
function restoreAgentSetup(opts) {
  const manifestPath = path6.join(opts.configDir, SETUP_STATE_FILENAME);
  const resolvedHome = path6.resolve(opts.homeDir ?? os3.homedir());
  const restoredFiles = [];
  const removedFiles = [];
  const skippedFiles = [];
  if (!fs6.existsSync(manifestPath)) {
    return { restoredFiles, removedFiles, skippedFiles };
  }
  try {
    if (fs6.lstatSync(manifestPath).isSymbolicLink()) {
      skippedFiles.push(manifestPath);
      return { restoredFiles, removedFiles, skippedFiles };
    }
  } catch {
    skippedFiles.push(manifestPath);
    return { restoredFiles, removedFiles, skippedFiles };
  }
  const allowedCreated = /* @__PURE__ */ new Set([
    path6.resolve(resolvedHome, ".claude", "skills", "nooops", "SKILL.md"),
    path6.resolve(resolvedHome, ".agents", "skills", "nooops", "SKILL.md"),
    path6.resolve(resolvedHome, ".cursor", "rules", "nooops.mdc"),
    path6.resolve(resolvedHome, ".codex", "skills", "nooops", "SKILL.md")
  ]);
  const allowedPatchedJson = /* @__PURE__ */ new Set([
    path6.resolve(resolvedHome, ".claude.json"),
    path6.resolve(resolvedHome, ".cursor", "mcp.json"),
    path6.resolve(resolvedHome, ".config", "opencode", "opencode.json")
  ]);
  const allowedPatchedToml = /* @__PURE__ */ new Set([
    path6.resolve(resolvedHome, ".codex", "config.toml")
  ]);
  let manifest;
  try {
    manifest = readManifest(opts.configDir);
  } catch {
    skippedFiles.push(manifestPath);
    return { restoredFiles, removedFiles, skippedFiles };
  }
  for (const filePath of manifest.createdFiles) {
    if (!isAllowedNonSymlinkTarget(filePath, allowedCreated, resolvedHome)) {
      skippedFiles.push(filePath);
      continue;
    }
    const resolved = path6.resolve(filePath);
    fs6.unlinkSync(resolved);
    removedFiles.push(resolved);
  }
  for (const [filePath, entry] of Object.entries(manifest.patchedJson)) {
    if (!entry || typeof entry !== "object" || !isAllowedRestoreKeyPath(entry.keyPath) || !isAllowedNonSymlinkTarget(filePath, allowedPatchedJson, resolvedHome)) {
      skippedFiles.push(filePath);
      continue;
    }
    const resolved = path6.resolve(filePath);
    let parsed;
    try {
      parsed = readJsonObjectOrThrow(resolved);
    } catch {
      skippedFiles.push(filePath);
      continue;
    }
    if (entry.hadPrevious) {
      setNestedJsonKey(parsed, entry.keyPath, entry.previousValue);
      writeTextAtomic(resolved, JSON.stringify(parsed, null, 2) + "\n");
      restoredFiles.push(resolved);
    } else {
      const shouldPruneParent = !entry.existedBefore || entry.hadParent === false;
      deleteNestedJsonKey(parsed, entry.keyPath, shouldPruneParent);
      if (!entry.existedBefore && Object.keys(parsed).length === 0) {
        fs6.unlinkSync(resolved);
        removedFiles.push(resolved);
      } else {
        writeTextAtomic(resolved, JSON.stringify(parsed, null, 2) + "\n");
        restoredFiles.push(resolved);
      }
    }
  }
  for (const [filePath, entry] of Object.entries(manifest.patchedToml)) {
    if (!entry || typeof entry !== "object" || !isAllowedNonSymlinkTarget(filePath, allowedPatchedToml, resolvedHome)) {
      skippedFiles.push(filePath);
      continue;
    }
    const resolved = path6.resolve(filePath);
    const current = fs6.readFileSync(resolved, "utf8");
    const cleaned = removeCodexManagedBlock(current);
    if (!entry.existedBefore && cleaned.trim() === "") {
      fs6.unlinkSync(resolved);
      removedFiles.push(resolved);
    } else {
      writeTextAtomic(resolved, cleaned);
      restoredFiles.push(resolved);
    }
  }
  if (fs6.existsSync(manifestPath)) {
    fs6.unlinkSync(manifestPath);
  }
  return { restoredFiles, removedFiles, skippedFiles };
}

// src/ssh.ts
import * as crypto7 from "node:crypto";
import * as fs7 from "node:fs";
import * as os4 from "node:os";
import * as path7 from "node:path";
import * as readline from "node:readline/promises";
import { spawnSync as spawnSync3 } from "node:child_process";
var DEFAULT_CLOUD_URL = "https://app.nooops.dev";
var NOOOPS_SSH_KEY_BASENAME = "nooops_ed25519";
var HOST_TOKEN_RE = /^nooops_host_[A-Za-z0-9_-]{16,128}$/;
var SSH_HOST_CHILD_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SUDO_USER",
  "TERM",
  "LANG",
  "LC_ALL",
  "SystemRoot",
  "SystemDrive",
  "ProgramData",
  "ProgramFiles",
  "COMPUTERNAME",
  "USERNAME",
  "USERPROFILE",
  "TEMP",
  "TMP",
  "PATHEXT",
  "WINDIR",
  "ComSpec"
];
function stripControlChars(value) {
  if (typeof value !== "string") return "";
  return sanitizeSingleLineText(value).trim();
}
function lstatOrNull2(targetPath) {
  try {
    return fs7.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}
function ensureSafeSshDir(sshDir) {
  const existing = lstatOrNull2(sshDir);
  if (existing) {
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory SSH path: ${sshDir}`);
    }
  } else {
    fs7.mkdirSync(sshDir, { recursive: true, mode: 448 });
    const created = lstatOrNull2(sshDir);
    if (!created || created.isSymbolicLink() || !created.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory SSH path: ${sshDir}`);
    }
  }
  try {
    fs7.chmodSync(sshDir, 448);
  } catch {
  }
}
function readSshFileIfRegular(filePath) {
  const st = lstatOrNull2(filePath);
  if (!st) return null;
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to read symlinked or non-regular SSH file: ${filePath}`);
  }
  return fs7.readFileSync(filePath, "utf8");
}
function writeSshFileAtomic(filePath, content, mode = 384) {
  const dir = path7.dirname(filePath);
  ensureSafeSshDir(dir);
  const st = lstatOrNull2(filePath);
  if (st && (st.isSymbolicLink() || !st.isFile())) {
    throw new Error(`Refusing to overwrite symlinked or non-regular SSH file: ${filePath}`);
  }
  const tmpPath = path7.join(
    dir,
    `.${path7.basename(filePath)}.tmp.${process.pid}.${crypto7.randomBytes(6).toString("hex")}`
  );
  try {
    fs7.writeFileSync(tmpPath, content, { encoding: "utf8", mode });
    try {
      fs7.chmodSync(tmpPath, mode);
    } catch {
    }
    fs7.renameSync(tmpPath, filePath);
  } finally {
    if (fs7.existsSync(tmpPath)) {
      fs7.rmSync(tmpPath, { force: true });
    }
  }
}
function detectSshGuardrails(opts) {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const uid = opts?.uid !== void 0 ? opts.uid : typeof process.getuid === "function" ? process.getuid() : null;
  const warnings = [];
  if (platform !== "win32" && (uid === 0 || Boolean(env.SUDO_USER))) {
    return {
      blocked: "Refusing to run `nooops ssh knock` as root or under sudo. Run as your normal user so keys are stored in your own ~/.ssh directory.",
      warnings
    };
  }
  if (env.WSL_DISTRO_NAME) {
    warnings.push(
      `WSL detected (${env.WSL_DISTRO_NAME}): keys and ~/.ssh/config will be written inside WSL, not Windows PowerShell (~\\.ssh). If you connect from Windows PowerShell or VS Code on Windows, run this command in PowerShell instead.`
    );
  }
  return { warnings };
}
async function ensureEd25519Key(sshDir, opts) {
  ensureSafeSshDir(sshDir);
  const privateKeyPath = path7.join(sshDir, NOOOPS_SSH_KEY_BASENAME);
  const publicKeyPath = path7.join(sshDir, `${NOOOPS_SSH_KEY_BASENAME}.pub`);
  const privStat = lstatOrNull2(privateKeyPath);
  const pubStat = lstatOrNull2(publicKeyPath);
  if (privStat && (privStat.isSymbolicLink() || !privStat.isFile())) {
    throw new Error(`Refusing to use symlinked or non-regular SSH private key: ${privateKeyPath}`);
  }
  if (pubStat && (pubStat.isSymbolicLink() || !pubStat.isFile())) {
    throw new Error(`Refusing to use symlinked or non-regular SSH public key: ${publicKeyPath}`);
  }
  const hasPrivate = privStat !== null;
  const hasPublic = pubStat !== null;
  let created = false;
  if (hasPrivate && !hasPublic) {
    throw new Error(
      `Found private key at ${privateKeyPath} without matching public key ${publicKeyPath}. Restore the .pub file (for example: ssh-keygen -y -f "${privateKeyPath}" > "${publicKeyPath}") or move the key aside before running \`nooops ssh knock\`.`
    );
  }
  if (!hasPrivate && hasPublic) {
    throw new Error(
      `Found public key at ${publicKeyPath} without matching private key ${privateKeyPath}. Restore the private key or remove the orphaned .pub file before running \`nooops ssh knock\`.`
    );
  }
  if (!hasPrivate && !hasPublic) {
    const runSpawn = opts?.spawnSyncImpl ?? spawnSync3;
    const hostLabel = (opts?.hostname ?? os4.hostname()).replace(/[^A-Za-z0-9._-]/g, "_") || "device";
    const res = runSpawn(
      "ssh-keygen",
      ["-t", "ed25519", "-N", "", "-C", `nooops@${hostLabel}`, "-f", privateKeyPath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
    );
    if (res.error || res.status !== 0) {
      const detail = res.error?.message || (res.stderr || res.stdout || "").trim() || `exit ${res.status}`;
      throw new Error(`Failed to generate SSH key with ssh-keygen (${detail}). Ensure OpenSSH client is installed.`);
    }
    created = true;
  }
  const rawPub = fs7.readFileSync(publicKeyPath, "utf8").trim();
  const parsed = parseOpenSshPublicKey(rawPub);
  if (!parsed) {
    throw new Error(`Existing public key at ${publicKeyPath} is not a valid OpenSSH public key.`);
  }
  const fingerprint = await sshPublicKeyFingerprint(parsed.keyBase64);
  return {
    privateKeyPath,
    publicKeyPath,
    publicKey: parsed.normalized,
    fingerprint,
    created
  };
}
function formatKnownHostsTarget(hostname3, port) {
  if (!isValidSshPort(port)) {
    throw new Error(`Invalid SSH port "${String(port)}".`);
  }
  return port === 22 ? hostname3 : `[${hostname3}]:${port}`;
}
function upsertKnownHost(knownHostsPath, hostname3, port, hostPubkey, slug) {
  if (!isValidSshHostname(hostname3)) {
    throw new Error(`Invalid SSH hostname "${hostname3}".`);
  }
  if (!isValidSshPort(port)) {
    throw new Error(`Invalid SSH port "${String(port)}".`);
  }
  const parsed = parseOpenSshPublicKey(hostPubkey);
  if (!parsed) {
    throw new Error("Server returned an invalid SSH host public key.");
  }
  const dir = path7.dirname(knownHostsPath);
  ensureSafeSshDir(dir);
  const target = formatKnownHostsTarget(hostname3.trim(), port);
  const marker = slug && isValidSshHostSlug(slug) ? ` # nooops-managed:${slug}` : " # nooops-managed";
  const entryCore = `${target} ${parsed.normalized}`;
  const entry = `${entryCore}${marker}`;
  const rawExisting = readSshFileIfRegular(knownHostsPath);
  const existing = rawExisting !== null ? rawExisting.split(/\r?\n/) : [];
  const unmanagedConflict = existing.some((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.includes("# nooops-managed")) return false;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3 || parts[0] !== target || parts[1] !== parsed.type) return false;
    return `${parts[0]} ${parts[1]} ${parts[2]}` !== entryCore;
  });
  if (unmanagedConflict) {
    const isolatedPath = path7.join(dir, "nooops_known_hosts");
    const isoRes = upsertKnownHost(isolatedPath, hostname3, port, hostPubkey, slug);
    return { ...isoRes, conflict: true, path: isolatedPath };
  }
  let rotated = false;
  const filtered = existing.filter((line) => {
    const trimmed = line.trim();
    if (!trimmed) return false;
    if (trimmed === entry || trimmed === entryCore) return false;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 3 && parts[0] === target && parts[1] === parsed.type && trimmed.includes("# nooops-managed")) {
      rotated = true;
      return false;
    }
    return true;
  });
  const alreadyPresent = existing.some((line) => {
    const t = line.trim();
    return t === entry || t === entryCore;
  });
  filtered.push(entry);
  writeSshFileAtomic(knownHostsPath, `${filtered.join("\n")}
`, 384);
  return { updated: !alreadyPresent, rotated, conflict: false, target, path: knownHostsPath };
}
function renderSshConfigBlock(entry) {
  if (!isValidSshHostSlug(entry.slug)) {
    throw new Error(`Invalid SSH host slug "${entry.slug}".`);
  }
  if (!isValidSshHostname(entry.hostname)) {
    throw new Error(`Invalid SSH hostname "${entry.hostname}".`);
  }
  if (!isValidSshPort(entry.port)) {
    throw new Error(`Invalid SSH port "${String(entry.port)}".`);
  }
  if (!isValidLinuxUser(entry.user)) {
    throw new Error(`Invalid Linux username "${entry.user}".`);
  }
  if (typeof entry.identityFile !== "string" || !entry.identityFile.trim() || /[\r\n\0"]/.test(entry.identityFile)) {
    throw new Error("Invalid SSH IdentityFile path.");
  }
  if (entry.userKnownHostsFile !== void 0 && (typeof entry.userKnownHostsFile !== "string" || !entry.userKnownHostsFile.trim() || /[\r\n\0"]/.test(entry.userKnownHostsFile))) {
    throw new Error("Invalid SSH UserKnownHostsFile path.");
  }
  const lines = [
    `# nooops:start ${entry.slug}`,
    `Host ${entry.slug}`,
    `  HostName ${entry.hostname}`
  ];
  if (entry.port !== 22) {
    lines.push(`  Port ${entry.port}`);
  }
  lines.push(
    `  User ${entry.user}`,
    `  IdentityFile "${entry.identityFile}"`,
    `  IdentitiesOnly yes`,
    `  ForwardAgent no`,
    `  ClearAllForwardings yes`,
    `  PermitLocalCommand no`
  );
  if (entry.userKnownHostsFile) {
    lines.push(`  UserKnownHostsFile "${entry.userKnownHostsFile}"`);
  }
  lines.push(`# nooops:end ${entry.slug}`);
  return lines.join("\n");
}
function upsertSshConfigBlock(configPath, entry) {
  const dir = path7.dirname(configPath);
  ensureSafeSshDir(dir);
  const block = renderSshConfigBlock(entry);
  const startMarker = `# nooops:start ${entry.slug}`;
  const endMarker = `# nooops:end ${entry.slug}`;
  const existing = readSshFileIfRegular(configPath) ?? "";
  const lines = existing ? existing.split(/\r?\n/) : [];
  let openSlug = null;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("# nooops:start ")) {
      const slug = trimmed.slice("# nooops:start ".length).trim();
      if (openSlug !== null) {
        throw new Error(
          `Malformed SSH config at ${configPath}: found "${trimmed}" before "# nooops:end ${openSlug}".`
        );
      }
      openSlug = slug;
    } else if (trimmed.startsWith("# nooops:end ")) {
      const slug = trimmed.slice("# nooops:end ".length).trim();
      if (openSlug !== slug) {
        throw new Error(
          `Malformed SSH config at ${configPath}: unexpected "${trimmed}" without matching "# nooops:start ${slug}".`
        );
      }
      openSlug = null;
    }
  }
  if (openSlug !== null) {
    throw new Error(
      `Malformed SSH config at ${configPath}: found "# nooops:start ${openSlug}" without matching "# nooops:end ${openSlug}".`
    );
  }
  const out = [];
  let skipping = false;
  let replaced = false;
  for (const line of lines) {
    if (line.trim() === startMarker) {
      skipping = true;
      if (!replaced) {
        out.push(block);
        replaced = true;
      }
      continue;
    }
    if (skipping) {
      if (line.trim() === endMarker) {
        skipping = false;
      }
      continue;
    }
    out.push(line);
  }
  if (skipping) {
    throw new Error(
      `Malformed SSH config at ${configPath}: found "${startMarker}" without matching "${endMarker}".`
    );
  }
  if (!replaced) {
    while (out.length > 0 && out[0] === "") {
      out.shift();
    }
    if (out.length > 0) {
      out.unshift(block, "");
    } else {
      out.push(block);
    }
  }
  const finalText = `${out.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd()}
`;
  writeSshFileAtomic(configPath, finalText, 384);
}
function listManagedSshHosts(configPath) {
  if (!fs7.existsSync(configPath)) return [];
  const lines = fs7.readFileSync(configPath, "utf8").split(/\r?\n/);
  const entries = [];
  let current = null;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.startsWith("# nooops:start ")) {
      current = { slug: line.slice("# nooops:start ".length).trim(), port: 22 };
      continue;
    }
    if (line.startsWith("# nooops:end ")) {
      const port = current?.port ?? 22;
      if (typeof current?.slug === "string" && isValidSshHostSlug(current.slug) && typeof current.hostname === "string" && isValidSshHostname(current.hostname) && typeof current.user === "string" && isValidLinuxUser(current.user) && isValidSshPort(port) && typeof current.identityFile === "string" && Boolean(current.identityFile.trim()) && !/[\r\n\0"]/.test(current.identityFile)) {
        entries.push({
          slug: current.slug,
          hostname: current.hostname,
          port,
          user: current.user,
          identityFile: current.identityFile
        });
      }
      current = null;
      continue;
    }
    if (!current) continue;
    const match = /^([A-Za-z]+)\s+(.+)$/.exec(line);
    if (!match) continue;
    const [, key, val] = match;
    if (key === "HostName") current.hostname = val.trim();
    else if (key === "Port") {
      const rawPort = val.trim();
      current.port = /^\d+$/.test(rawPort) ? Number(rawPort) : NaN;
    } else if (key === "User") current.user = val.trim();
    else if (key === "IdentityFile") {
      let idVal = val.trim();
      if (idVal.length >= 2 && idVal.startsWith('"') && idVal.endsWith('"')) {
        idVal = idVal.slice(1, -1);
      }
      current.identityFile = idVal;
    }
  }
  return entries;
}
function readExistingSessionUrl(sessionFile, env = process.env) {
  const envUrl = env.NOOOPS_URL?.trim();
  if (envUrl) {
    return normalizeTrustedServerUrl(envUrl);
  }
  if (!fs7.existsSync(sessionFile)) return null;
  let parsed;
  try {
    parsed = JSON.parse(fs7.readFileSync(sessionFile, "utf8"));
  } catch {
    throw new Error(
      `Malformed session file at ${sessionFile}. Fix or delete it, or re-run \`nooops connect\`.`
    );
  }
  if (typeof parsed?.url !== "string" || !parsed.url.trim()) {
    throw new Error(`Session file at ${sessionFile} is missing a valid server "url".`);
  }
  return normalizeTrustedServerUrl(parsed.url.trim());
}
function formatExpiry(expiresAt) {
  if (!expiresAt) return "until revoked";
  const d = new Date(expiresAt * 1e3);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
}
async function cmdSshKnock(args, opts) {
  const env = opts?.env ?? process.env;
  const theme = createCliTheme(process.stderr, env);
  const writeErr = opts?.stderrWrite ?? ((chunk) => process.stderr.write(chunk));
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const sleep2 = opts?.sleepImpl ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const sshDir = opts?.sshDir ?? path7.join(os4.homedir(), ".ssh");
  const sessionFile = opts?.sessionFile ?? path7.join(os4.homedir(), ".config", "nooops", "session.json");
  const guard = detectSshGuardrails({ env, uid: opts?.uid, platform: opts?.platform });
  if (guard.blocked) {
    throw new Error(guard.blocked);
  }
  for (const w of guard.warnings) {
    writeErr(`${theme.warn} ${theme.amber(w)}
`);
  }
  let hostHint;
  let linuxUser;
  let deviceName = os4.hostname();
  let explicitUrl;
  let skipVerify = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--user") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --user.");
      }
      linuxUser = args[++i];
    } else if (arg === "--name") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --name.");
      }
      deviceName = args[++i];
    } else if (arg === "--url") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --url.");
      }
      explicitUrl = args[++i];
    } else if (arg === "--no-verify") {
      skipVerify = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh knock\`.`);
    } else if (!hostHint) {
      hostHint = arg;
    } else {
      throw new Error(`Unexpected extra argument "${arg}" for \`nooops ssh knock\`.`);
    }
  }
  if (linuxUser && !isValidLinuxUser(linuxUser)) {
    throw new Error(`Invalid Linux username "${linuxUser}" (root is not allowed).`);
  }
  const sessionUrl = readExistingSessionUrl(sessionFile, env);
  const url = normalizeTrustedServerUrl(explicitUrl ?? sessionUrl ?? DEFAULT_CLOUD_URL);
  const envToken = loadTokenFromEnv(env);
  const sendDeviceBearer = Boolean(envToken) && (!explicitUrl || sessionUrl !== null && url === sessionUrl);
  writeErr(`
${theme.green("[1/4]")} ${theme.bold(theme.bright("Preparing local SSH key"))}
`);
  const key = await ensureEd25519Key(sshDir, { spawnSyncImpl: opts?.spawnSyncImpl });
  writeErr(
    `  ${theme.ok} ${key.created ? "Generated new ED25519 key" : "Using existing ED25519 key"} ${theme.muted(`(${key.fingerprint})`)}

`
  );
  writeErr(`${theme.green("[2/4]")} ${theme.bold(theme.bright("Knocking on NoOops"))}
`);
  const startHeaders = { "content-type": "application/json" };
  if (sendDeviceBearer && envToken) {
    startHeaders.authorization = `Bearer ${envToken}`;
  }
  const startResp = await fetchImpl(`${url}/api/ssh/knock/start`, {
    method: "POST",
    headers: startHeaders,
    redirect: "error",
    body: JSON.stringify({
      public_key: key.publicKey,
      device_name: deviceName,
      ...hostHint ? { host_hint: hostHint } : {},
      ...linuxUser ? { linux_user: linuxUser } : {},
      os: `${process.platform}/${os4.release()}`
    })
  });
  if (!startResp.ok) {
    const errJson = await startResp.json().catch(() => ({}));
    const safeErr = stripControlChars(errJson.error);
    throw new Error(safeErr || `Failed to start SSH knock (HTTP ${startResp.status})`);
  }
  const start = await startResp.json();
  if (start.fingerprint !== key.fingerprint) {
    throw new Error("Server returned a mismatched SSH key fingerprint. Aborting.");
  }
  let parsedVerify;
  try {
    parsedVerify = new URL(start.verification_uri_complete);
  } catch {
    throw new Error("Server returned an invalid verification URL.");
  }
  if (parsedVerify.origin !== url) {
    throw new Error(`Untrusted verification URL origin "${parsedVerify.origin}" does not match "${url}".`);
  }
  const safeUserCode = stripControlChars(start.user_code);
  const safePhrase = stripControlChars(start.confirmation_phrase);
  if (!safeUserCode || !safePhrase) {
    throw new Error("Server returned an empty approval code or confirmation phrase.");
  }
  const rows = [
    ["Open URL", theme.green(parsedVerify.toString())],
    ["Code", theme.bold(theme.bright(safeUserCode))],
    ["Phrase", theme.bold(theme.green(safePhrase))],
    ["Device", theme.soft(stripControlChars(deviceName))],
    ["Key", theme.muted(key.fingerprint)]
  ];
  if (hostHint) rows.push(["Target host", theme.soft(stripControlChars(hostHint))]);
  if (linuxUser) rows.push(["Linux user", theme.soft(linuxUser)]);
  const panel = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright("Approve SSH Knock on your phone"))}`,
    formatKeyValues(rows, theme),
    {
      tone: "green",
      footer: theme.muted("Verify the 3-word phrase and key fingerprint before approving."),
      theme
    }
  );
  writeErr(`
${panel}

`);
  writeErr(`${theme.green("[3/4]")} ${theme.bold(theme.bright("Waiting for approval..."))}
`);
  let intervalMs = Math.max(4, start.interval || 5) * 1e3;
  const deadline = Date.now() + Math.max(60, start.expires_in || 300) * 1e3;
  let approved = null;
  while (Date.now() < deadline) {
    await sleep2(intervalMs);
    const pollResp = await fetchImpl(`${url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "error",
      body: JSON.stringify({ device_code: start.device_code })
    });
    const poll = await pollResp.json().catch(() => ({}));
    if (poll.status === "pending") continue;
    if (poll.status === "slow_down") {
      intervalMs += 2e3;
      continue;
    }
    if (poll.status === "approved" && poll.host && poll.linux_user) {
      approved = poll;
      break;
    }
    if (poll.status === "denied") {
      throw new Error(stripControlChars(poll.error) || "SSH knock was denied.");
    }
    throw new Error(stripControlChars(poll.error) || "SSH knock expired before approval.");
  }
  if (!approved || !approved.host || typeof approved.linux_user !== "string") {
    throw new Error("Timed out waiting for SSH knock approval.");
  }
  const approvedHost = approved.host;
  if (typeof approvedHost.slug !== "string" || !isValidSshHostSlug(approvedHost.slug)) {
    throw new Error("Server returned an invalid SSH host slug.");
  }
  if (typeof approvedHost.hostname !== "string" || !isValidSshHostname(approvedHost.hostname)) {
    throw new Error("Server returned an invalid SSH hostname.");
  }
  if (!isValidSshPort(approvedHost.port)) {
    throw new Error(`Server returned an invalid SSH port "${stripControlChars(String(approvedHost.port))}".`);
  }
  if (typeof approvedHost.host_pubkey !== "string" || !parseOpenSshPublicKey(approvedHost.host_pubkey)) {
    throw new Error("Server returned an invalid SSH host public key.");
  }
  if (!isValidLinuxUser(approved.linux_user)) {
    throw new Error("Server returned an invalid Linux username.");
  }
  const approvedSlug = approvedHost.slug;
  if (hostHint && approvedSlug.toLowerCase() !== hostHint.trim().toLowerCase()) {
    throw new Error(
      `Server returned host "${approvedSlug}", which does not match requested host "${stripControlChars(hostHint)}". Aborting.`
    );
  }
  const approvedHostname = approvedHost.hostname;
  const approvedPort = approvedHost.port;
  const approvedHostPubkey = approvedHost.host_pubkey;
  const approvedUser = approved.linux_user;
  writeErr(`  ${theme.ok} ${theme.green("Approved")} ${theme.muted(`(${approvedUser}@${approvedSlug})`)}

`);
  writeErr(`${theme.green("[4/4]")} ${theme.bold(theme.bright("Configuring local SSH"))}
`);
  const knownHostsPath = path7.join(sshDir, "known_hosts");
  const configPath = path7.join(sshDir, "config");
  const kh = upsertKnownHost(knownHostsPath, approvedHostname, approvedPort, approvedHostPubkey, approvedSlug);
  if (kh.conflict) {
    writeErr(
      `  ${theme.warn} ${theme.amber(`Warning: ${knownHostsPath} already has a different key for ${kh.target}; left untouched and isolated NoOops pin in ${kh.path}.`)}
`
    );
  } else if (kh.rotated) {
    writeErr(
      `  ${theme.warn} ${theme.amber(`Notice: rotated existing NoOops host key for ${kh.target} in ${kh.path}`)}
`
    );
  }
  writeErr(`  ${theme.ok} Pinned host key in ${theme.muted(kh.path)} (${kh.target})
`);
  upsertSshConfigBlock(configPath, {
    slug: approvedSlug,
    hostname: approvedHostname,
    port: approvedPort,
    user: approvedUser,
    identityFile: key.privateKeyPath,
    ...kh.conflict ? { userKnownHostsFile: kh.path } : {}
  });
  writeErr(`  ${theme.ok} Updated ${theme.muted(configPath)} with Host ${theme.bright(approvedSlug)}
`);
  let liveVerified = false;
  if (!skipVerify) {
    const runSpawn = opts?.spawnSyncImpl ?? spawnSync3;
    for (let attempt = 1; attempt <= 3; attempt++) {
      const check = runSpawn(
        "ssh",
        [
          "-o",
          "BatchMode=yes",
          "-o",
          "ConnectTimeout=5",
          "-o",
          "ForwardAgent=no",
          "-o",
          "ClearAllForwardings=yes",
          "-o",
          "PermitLocalCommand=no",
          "--",
          approvedSlug,
          "echo NOOOPS_SSH_OK"
        ],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
      );
      if (!check.error && check.status === 0 && (check.stdout || "").includes("NOOOPS_SSH_OK")) {
        liveVerified = true;
        break;
      }
      if (attempt < 3) {
        writeErr(`  ${theme.muted(`Waiting for host sync (attempt ${attempt}/3)...`)}
`);
        await sleep2(5e3);
      }
    }
  }
  const readyRows = [
    ["Connect with", theme.bold(theme.green(`ssh ${approvedSlug}`))],
    ["Target", theme.soft(`${approvedUser}@${approvedHostname}:${approvedPort}`)],
    ["Expires", theme.soft(formatExpiry(approved.expires_at))],
    [
      "Live check",
      skipVerify ? theme.muted("skipped (--no-verify)") : liveVerified ? theme.green("connected") : theme.amber("pending host sync (try `ssh " + approvedSlug + "` in ~30s)")
    ]
  ];
  const readyPanel = formatPanel(
    `${theme.ok} ${theme.bold(theme.green("SSH Ready"))}`,
    formatKeyValues(readyRows, theme),
    {
      tone: "green",
      footer: theme.muted("Revoke anytime from your phone or dashboard -> Access -> Devices and servers."),
      theme
    }
  );
  writeErr(`
${readyPanel}
`);
}
async function cmdSshStatus(args, opts) {
  const env = opts?.env ?? process.env;
  const theme = createCliTheme(process.stdout, env);
  const writeOut = opts?.stdoutWrite ?? ((chunk) => process.stdout.write(chunk));
  const sshDir = opts?.sshDir ?? path7.join(os4.homedir(), ".ssh");
  let noProbe = false;
  for (const arg of args) {
    if (arg === "--no-probe") {
      noProbe = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh status\`.`);
    } else {
      throw new Error(`Unexpected argument "${arg}" for \`nooops ssh status\`.`);
    }
  }
  const pubPath = path7.join(sshDir, `${NOOOPS_SSH_KEY_BASENAME}.pub`);
  let keyLine = theme.muted(`(no ~/.ssh/${NOOOPS_SSH_KEY_BASENAME}.pub yet)`);
  const rawPub = lstatOrNull2(pubPath)?.isFile() ? fs7.readFileSync(pubPath, "utf8") : null;
  if (rawPub !== null) {
    const parsed = parseOpenSshPublicKey(rawPub);
    if (parsed) {
      keyLine = theme.soft(await sshPublicKeyFingerprint(parsed.keyBase64));
    }
  }
  const configPath = path7.join(sshDir, "config");
  const hosts = listManagedSshHosts(configPath);
  const lines = [
    ...formatKeyValues([["Local key", keyLine]], theme),
    ""
  ];
  if (hosts.length === 0) {
    lines.push(theme.muted("No NoOops-managed SSH hosts yet. Run `nooops ssh knock <host>` to request access."));
  } else {
    const runSpawn = opts?.spawnSyncImpl ?? spawnSync3;
    for (const h of hosts) {
      let state = theme.muted("configured");
      if (!noProbe) {
        const res = runSpawn(
          "ssh",
          [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=4",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "PermitLocalCommand=no",
            "--",
            h.slug,
            "echo OK"
          ],
          { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
        );
        state = !res.error && res.status === 0 ? theme.green("reachable") : theme.amber("unreachable or revoked");
      }
      lines.push(
        `  ${theme.bright(h.slug)}  ${theme.soft(`${h.user}@${h.hostname}:${h.port}`)}  ${state}`
      );
    }
  }
  const panel = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright("NoOops SSH Status"))}`,
    lines,
    { tone: "green", theme }
  );
  writeOut(`${panel}
`);
}
function discoverLocalSshHosts(sshDir) {
  const configPath = path7.join(sshDir, "config");
  const knownHostsPath = path7.join(sshDir, "known_hosts");
  const knownKeyMap = /* @__PURE__ */ new Map();
  if (fs7.existsSync(knownHostsPath)) {
    for (const raw of fs7.readFileSync(knownHostsPath, "utf8").split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith("|")) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 3) continue;
      const targets = parts[0].split(",");
      const parsed = parseOpenSshPublicKey(`${parts[1]} ${parts[2]}`);
      if (!parsed) continue;
      for (const target of targets) {
        const key = target.trim().toLowerCase();
        if (!knownKeyMap.has(key) || parsed.type === "ssh-ed25519") {
          knownKeyMap.set(key, parsed.normalized);
        }
      }
    }
  }
  if (!fs7.existsSync(configPath)) return [];
  const managedSlugs = new Set(listManagedSshHosts(configPath).map((h) => h.slug.toLowerCase()));
  const lines = fs7.readFileSync(configPath, "utf8").split(/\r?\n/);
  const discovered = [];
  let cur = null;
  const flush = () => {
    if (!cur) return;
    const hostname3 = cur.hostname || cur.alias;
    if (isValidSshHostname(hostname3) && isValidSshPort(cur.port)) {
      const khTarget = formatKnownHostsTarget(hostname3, cur.port).toLowerCase();
      discovered.push({
        alias: cur.alias,
        hostname: hostname3,
        port: cur.port,
        user: cur.user && isValidLinuxUser(cur.user) ? cur.user : null,
        hostPubkey: knownKeyMap.get(khTarget) ?? null,
        managedByNooops: managedSlugs.has(cur.alias.toLowerCase())
      });
    }
    cur = null;
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^([A-Za-z]+)\s+(.+)$/.exec(line);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const val = match[2].trim();
    if (key === "host") {
      flush();
      const firstAlias = val.split(/\s+/)[0] ?? "";
      if (!firstAlias || /[*?!]/.test(firstAlias)) {
        cur = null;
      } else {
        cur = { alias: firstAlias, port: 22 };
      }
      continue;
    }
    if (!cur) continue;
    if (key === "hostname") cur.hostname = val;
    else if (key === "port") cur.port = /^\d+$/.test(val) ? Number(val) : -1;
    else if (key === "user") cur.user = val;
  }
  flush();
  return discovered;
}
async function cmdSshDiscover(args, opts) {
  for (const arg of args) {
    if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh discover\`.`);
    }
    throw new Error(`Unexpected argument "${arg}" for \`nooops ssh discover\`.`);
  }
  const env = opts?.env ?? process.env;
  const theme = createCliTheme(process.stdout, env);
  const writeOut = opts?.stdoutWrite ?? ((chunk) => process.stdout.write(chunk));
  const sshDir = opts?.sshDir ?? path7.join(os4.homedir(), ".ssh");
  const hosts = discoverLocalSshHosts(sshDir);
  if (hosts.length === 0) {
    writeOut(
      `${theme.muted("No existing SSH hosts found in ~/.ssh/config. Register hosts in your dashboard -> Access -> Devices and servers.")}
`
    );
    return;
  }
  const lines = [];
  for (const h of hosts) {
    const tag = h.managedByNooops ? theme.green("[managed]") : theme.soft("[unmanaged]");
    const userPart = h.user ? `${h.user}@` : "";
    lines.push(`  ${theme.bright(h.alias)}  ${theme.soft(`${userPart}${h.hostname}:${h.port}`)}  ${tag}`);
    if (h.hostPubkey) {
      lines.push(`    ${theme.muted(`Host key: ${h.hostPubkey.slice(0, 64)}...`)}`);
    } else {
      lines.push(`    ${theme.amber(`No pinned key in known_hosts -> ssh-keyscan -p ${h.port} -t ed25519 ${h.hostname}`)}`);
    }
  }
  const panel = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright(`Discovered ${hosts.length} local SSH host${hosts.length === 1 ? "" : "s"}`))}`,
    lines,
    {
      tone: "green",
      footer: theme.muted("Register any unmanaged host in Dashboard -> Access -> Devices and servers to enable 1-tap phone lock & revoke."),
      theme
    }
  );
  writeOut(`${panel}
`);
}
async function cmdSshHost(args, opts) {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const theme = createCliTheme(process.stderr, env);
  const writeErr = opts?.stderrWrite ?? ((chunk) => process.stderr.write(chunk));
  const sessionFile = opts?.sessionFile ?? path7.join(os4.homedir(), ".config", "nooops", "session.json");
  let explicitUrl;
  let explicitHostToken = opts?.hostToken?.trim() || void 0;
  let strict = false;
  let kick = false;
  let yes = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--url") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --url.");
      }
      explicitUrl = args[++i];
    } else if (arg === "--host-token") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --host-token.");
      }
      explicitHostToken = args[++i].trim();
    } else if (arg === "--strict") {
      strict = true;
      kick = true;
    } else if (arg === "--kick") {
      kick = true;
    } else if (arg === "--yes" || arg === "-y") {
      yes = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh host\`.`);
    } else {
      throw new Error(`Unexpected argument "${arg}" for \`nooops ssh host\`.`);
    }
  }
  if (explicitHostToken !== void 0 && !HOST_TOKEN_RE.test(explicitHostToken)) {
    throw new Error("Invalid --host-token format (expected nooops_host_<token>).");
  }
  if (platform !== "linux" && platform !== "win32") {
    throw new Error(`nooops ssh host is supported on Linux and Windows Server (detected ${platform}).`);
  }
  let url = explicitUrl ?? readExistingSessionUrl(sessionFile, env) ?? DEFAULT_CLOUD_URL;
  url = normalizeTrustedServerUrl(url);
  if (platform === "linux" && !explicitUrl) {
    const uid = opts?.uid !== void 0 ? opts.uid : typeof process.getuid === "function" ? process.getuid() : null;
    const cfgCandidates = [
      uid !== null && uid > 0 ? `/etc/nooops/users/${uid}/config.json` : null,
      "/etc/nooops/config.json"
    ].filter((p) => Boolean(p));
    for (const cfgPath of cfgCandidates) {
      try {
        if (!fs7.existsSync(cfgPath)) continue;
        const raw = JSON.parse(fs7.readFileSync(cfgPath, "utf8"));
        if (Array.isArray(raw.allowedServerUrls) && raw.allowedServerUrls.length > 0) {
          const allowed = raw.allowedServerUrls.filter((u) => typeof u === "string").map((u) => {
            try {
              return normalizeTrustedServerUrl(u);
            } catch {
              return "";
            }
          }).filter(Boolean);
          if (allowed.length > 0 && !allowed.includes(url)) {
            throw new Error(
              `Refusing sudo SSH host enrollment against "${url}" because it is not listed in ${cfgPath} allowedServerUrls. Pass --url explicitly if intended.`
            );
          }
          break;
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith("Refusing sudo SSH host enrollment")) {
          throw err;
        }
      }
    }
  }
  const isWin = platform === "win32";
  const scriptText = isWin ? sshHostWindowsInstallScript(url) : sshHostInstallScript(url);
  if (!scriptText.trim()) {
    throw new Error("Bundled host installer script is empty.");
  }
  const scriptSha256 = crypto7.createHash("sha256").update(scriptText, "utf8").digest("hex");
  const modeLabel = strict ? "strict (only NoOops & emergency keys, kick-on-revoke=1)" : kick ? "additive (kick-on-revoke=1)" : "additive (kick-on-revoke=0)";
  const machineHost = stripControlChars(opts?.hostname ?? os4.hostname()) || "host";
  writeErr(
    `
${theme.green("[1/2]")} ${theme.bold(theme.bright("Prepared TUF-bundled SSH host installer"))}
  ${theme.muted("Vault URL:")}  ${theme.soft(url)}
  ${theme.muted("Mode:")}       ${theme.soft(modeLabel)}
  ${theme.muted("SHA-256:")}    ${theme.muted(scriptSha256)}
`
  );
  if (!yes) {
    writeErr(
      `
${theme.warn} ${theme.amber(`Warning: THIS machine (${machineHost}) will be configured as an SSH server (modifies sshd_config and installs background key sync).`)}
`
    );
    const question = `  Configure THIS machine (${machineHost}) as a NoOops SSH host? [y/N]: `;
    let answer;
    if (opts?.confirmPrompt) {
      answer = await opts.confirmPrompt(question);
    } else {
      const isInteractive = opts?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
      if (!isInteractive) {
        throw new Error(
          `Refusing to configure THIS machine (${machineHost}) as an SSH server in non-interactive mode without --yes. Pass --yes (-y) to confirm.`
        );
      }
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      try {
        answer = await rl.question(question);
      } finally {
        rl.close();
      }
    }
    const normalizedAnswer = answer.trim().toLowerCase();
    if (normalizedAnswer !== "y" && normalizedAnswer !== "yes") {
      throw new Error("SSH host setup cancelled.");
    }
  }
  writeErr(`${theme.green("[2/2]")} ${theme.bold(theme.bright("Running host registration & sync setup"))}
`);
  const childEnv = {};
  for (const key of SSH_HOST_CHILD_ENV_ALLOWLIST) {
    const val = env[key];
    if (typeof val === "string") {
      childEnv[key] = val;
    }
  }
  childEnv.NOOOPS_URL = url;
  childEnv.NOOOPS_SSH_STRICT = strict ? "1" : "0";
  childEnv.NOOOPS_KICK_ON_REVOKE = kick ? "1" : "0";
  if (explicitHostToken) {
    childEnv.NOOOPS_HOST_TOKEN = explicitHostToken;
  }
  const runSpawn = opts?.spawnSyncImpl ?? ((cmd, cmdArgs, options) => spawnSync3(cmd, cmdArgs, options));
  const tmpDir = fs7.mkdtempSync(path7.join(os4.tmpdir(), "nooops-ssh-host-"));
  try {
    try {
      fs7.chmodSync(tmpDir, 448);
    } catch {
    }
    const scriptPath = path7.join(tmpDir, isWin ? "ssh-host.ps1" : "ssh-host.sh");
    fs7.writeFileSync(scriptPath, scriptText, { encoding: "utf8", mode: 448 });
    try {
      fs7.chmodSync(scriptPath, 448);
    } catch {
    }
    let res;
    if (isWin) {
      res = runSpawn(
        "powershell.exe",
        ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
        {
          stdio: "inherit",
          env: childEnv
        }
      );
    } else {
      const uid = opts?.uid !== void 0 ? opts.uid : typeof process.getuid === "function" ? process.getuid() : null;
      const isRoot = uid === 0;
      const cmd = isRoot ? "bash" : "sudo";
      const cmdArgs = isRoot ? [scriptPath] : [
        ...explicitHostToken ? ["--preserve-env=NOOOPS_HOST_TOKEN"] : [],
        "env",
        `NOOOPS_URL=${url}`,
        `NOOOPS_SSH_STRICT=${strict ? "1" : "0"}`,
        `NOOOPS_KICK_ON_REVOKE=${kick ? "1" : "0"}`,
        "bash",
        scriptPath
      ];
      res = runSpawn(cmd, cmdArgs, {
        stdio: "inherit",
        env: childEnv
      });
    }
    if (res.error || res.status !== 0) {
      const detail = res.error?.message || `exit code ${res.status ?? "unknown"}`;
      throw new Error(`SSH host setup did not complete (${detail}).`);
    }
  } finally {
    fs7.rmSync(tmpDir, { recursive: true, force: true });
  }
}
async function cmdSsh(args, opts) {
  const [sub, ...rest] = args;
  if (sub === "knock") {
    return cmdSshKnock(rest, opts);
  }
  if (sub === "host" || sub === "register") {
    return cmdSshHost(rest, {
      sessionFile: opts?.sessionFile,
      env: opts?.env,
      platform: opts?.platform,
      uid: opts?.uid,
      stdinIsTTY: opts?.stdinIsTTY,
      confirmPrompt: opts?.promptLine,
      fetchImpl: opts?.fetchImpl,
      stderrWrite: opts?.stderrWrite
    });
  }
  if (sub === "status") {
    return cmdSshStatus(rest, opts);
  }
  if (sub === "discover") {
    return cmdSshDiscover(rest, opts);
  }
  throw new Error(
    "Usage:\n  nooops ssh knock [host] [--user <name>] [--name <device>] [--url <url>]\n  nooops ssh host [--strict] [--kick] [--yes] [--url <url>]\n  nooops ssh status [--no-probe]\n  nooops ssh discover"
  );
}

// src/index.ts
var DEFAULT_URL = "https://nooops.dev";
var MAX_BACKUP_FILE_BYTES = 64 * 1024 * 1024;
var MIN_BACKUP_PBKDF2_ITERATIONS = 1e5;
var MAX_BACKUP_PBKDF2_ITERATIONS = 1e6;
var SESSION_DIR = path8.join(os5.homedir(), ".config", "nooops");
var SESSION_FILE = path8.join(SESSION_DIR, "session.json");
var SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
var lastLoadedDeviceToken = null;
function validateScope(activeScope) {
  const trimmed = String(activeScope ?? "").trim();
  const parts = trimmed.split("/");
  if (parts.length < 2 || parts.length > 3 || parts.some((p) => !p)) {
    throw new Error(`Invalid scope "${activeScope}". Expected owner/repo or owner/repo/env.`);
  }
  for (const part of parts) {
    if (part === "." || part === ".." || !SAFE_SEGMENT_RE.test(part)) {
      throw new Error(`Invalid scope segment "${part}".`);
    }
  }
  return [parts[0], parts[1], parts[2]];
}
function parseGitHubRemoteUrl(rawUrl) {
  const trimmed = rawUrl.trim();
  const m = /^(?:https?:\/\/|ssh:\/\/)?(?:[^@\s]+@)?github\.com[:/]([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/i.exec(
    trimmed
  );
  if (!m) return null;
  const candidate = `${m[1]}/${m[2]}`;
  try {
    validateScope(candidate);
    return candidate;
  } catch {
    return null;
  }
}
function isUncOrNetworkPath2(raw) {
  return raw.startsWith("\\\\") || raw.startsWith("//") || /^\\\\\?\\unc\\/i.test(raw);
}
function readBoundedRegularFile(filePath, maxBytes = 65536) {
  if (isUncOrNetworkPath2(filePath)) return null;
  let st;
  try {
    st = fs8.lstatSync(filePath);
  } catch {
    return null;
  }
  if (st.isSymbolicLink() || !st.isFile() || st.size < 0 || st.size > maxBytes) {
    return null;
  }
  const openFlags = process.platform === "win32" ? fs8.constants.O_RDONLY : fs8.constants.O_RDONLY | (fs8.constants.O_NOFOLLOW ?? 0);
  let fd = null;
  try {
    fd = fs8.openSync(filePath, openFlags);
    const fst = fs8.fstatSync(fd);
    if (!fst.isFile() || fst.size < 0 || fst.size > maxBytes) {
      return null;
    }
    if (fst.size === 0) return "";
    const toRead = Math.min(maxBytes, fst.size);
    const buf = Buffer.alloc(toRead);
    let offset = 0;
    while (offset < toRead) {
      const n = fs8.readSync(fd, buf, offset, toRead - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    if (offset === maxBytes) {
      const probe = Buffer.alloc(1);
      if (fs8.readSync(fd, probe, 0, 1, offset) > 0) {
        return null;
      }
    }
    return buf.subarray(0, offset).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs8.closeSync(fd);
      } catch {
      }
    }
  }
}
function detectGitScope(cwd = process.cwd()) {
  try {
    if (!cwd || isUncOrNetworkPath2(cwd)) return null;
    let dir = path8.resolve(cwd);
    if (isUncOrNetworkPath2(dir)) return null;
    for (let depth = 0; depth < 25; depth++) {
      const dotGit = path8.join(dir, ".git");
      let hasDotGit = false;
      try {
        fs8.lstatSync(dotGit);
        hasDotGit = true;
      } catch {
        hasDotGit = false;
      }
      if (hasDotGit) {
        const validated = resolveValidatedGitDirs(dir);
        if (!validated) return null;
        let configPath = path8.join(validated.gitDir, "config");
        const localCfg = readBoundedRegularFile(configPath, 65536);
        let cfg = localCfg;
        if (cfg === null && validated.commonDir !== validated.gitDir) {
          configPath = path8.join(validated.commonDir, "config");
          cfg = readBoundedRegularFile(configPath, 65536);
        }
        if (cfg === null) return null;
        const originSection = /^[ \t]*\[remote\s+"origin"\]([\s\S]*?)(?:\r?\n[ \t]*\[|(?![\s\S]))/m.exec(cfg);
        if (!originSection) return null;
        const urlMatch = /^[ \t]*url[ \t]*=[ \t]*(.+)$/m.exec(originSection[1]);
        if (!urlMatch) return null;
        return parseGitHubRemoteUrl(urlMatch[1]);
      }
      const parent = path8.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch {
    return null;
  }
  return null;
}
function resolveAutoScope(savedScope, grantedScopes, env = process.env, cwd = process.cwd()) {
  const fromEnv = env.NOOOPS_SCOPE?.trim();
  if (fromEnv) return { scope: fromEnv, source: "env" };
  const cleanSaved = savedScope?.trim() || null;
  const gitScope = detectGitScope(cwd);
  if (gitScope) {
    const lowerGit = gitScope.toLowerCase();
    if (cleanSaved && cleanSaved.toLowerCase().startsWith(`${lowerGit}/`)) {
      return { scope: cleanSaved, source: "saved" };
    }
    const exactGrant = grantedScopes.find((g) => g.toLowerCase() === lowerGit);
    if (exactGrant) {
      if (cleanSaved && cleanSaved.toLowerCase() !== lowerGit && !env.VITEST) {
        process.stderr.write(
          `[nooops] Using git-detected scope "${exactGrant}" (session default is "${cleanSaved}"; pass --scope to override).
`
        );
      }
      return { scope: exactGrant, source: "git" };
    }
    if (!cleanSaved) {
      const [gitOwner] = lowerGit.split("/");
      for (const g of grantedScopes) {
        const lowerG = g.toLowerCase();
        if (lowerG === "*" || lowerG === gitOwner) {
          return { scope: gitScope, source: "git" };
        }
      }
      if (grantedScopes.length === 0) {
        return { scope: gitScope, source: "git" };
      }
    }
  }
  if (cleanSaved) return { scope: cleanSaved, source: "saved" };
  return { scope: null, source: "none" };
}
function buildEnvExports(baseUrl, activeScope, deviceToken, shell = process.platform === "win32" ? "powershell" : "sh") {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const [owner, repo, env] = validateScope(activeScope);
  const scopePrefix = env ? `${cleanBase}/s/${owner}/${repo}/env/${env}` : `${cleanBase}/s/${owner}/${repo}`;
  const vars = [
    ["NOOOPS_SCOPE", activeScope],
    ["OPENAI_BASE_URL", `${scopePrefix}/openai/v1`],
    ["OPENAI_API_KEY", deviceToken],
    ["ANTHROPIC_BASE_URL", `${scopePrefix}/anthropic`],
    ["ANTHROPIC_API_KEY", deviceToken],
    ["DEEPSEEK_BASE_URL", `${scopePrefix}/deepseek`],
    ["DEEPSEEK_API_KEY", deviceToken],
    ["RESEND_BASE_URL", `${scopePrefix}/resend`],
    ["RESEND_API_KEY", deviceToken],
    ["ELEVENLABS_BASE_URL", `${scopePrefix}/elevenlabs`],
    ["ELEVENLABS_API_KEY", deviceToken]
  ];
  if (shell === "powershell") {
    return vars.map(([k, v]) => `$env:${k} = '${v.replace(/'/g, "''")}'`).join("\n");
  }
  return vars.map(([k, v]) => `export ${k}='${v.replace(/'/g, `'\\''`)}'`).join("\n");
}
function buildCallUrl(baseUrl, activeScope, service, reqPath) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  let baseOrigin;
  try {
    baseOrigin = new URL(cleanBase).origin;
  } catch {
    throw new Error(`Invalid base URL "${baseUrl}".`);
  }
  const [owner, repo, env] = validateScope(activeScope);
  const cleanService = String(service ?? "").trim();
  if (!SAFE_SEGMENT_RE.test(cleanService) || cleanService === "." || cleanService === "..") {
    throw new Error(`Invalid service "${service}".`);
  }
  const rawPath = String(reqPath ?? "");
  if (!rawPath || /[\r\n\0\\]/.test(rawPath)) {
    throw new Error(`Invalid request path "${reqPath}".`);
  }
  if (rawPath.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath)) {
    throw new Error(`Invalid request path "${reqPath}".`);
  }
  const cleanPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  const pathOnly = cleanPath.split(/[?#]/, 1)[0] ?? "";
  for (const seg of pathOnly.split("/")) {
    if (!seg) continue;
    const lower = seg.toLowerCase();
    if (seg === "." || seg === ".." || lower.includes("%2e") || lower.includes("%2f") || lower.includes("%5c")) {
      throw new Error(`Path traversal segment rejected in request path "${reqPath}".`);
    }
  }
  const expectedPrefix = env ? `/s/${owner}/${repo}/env/${env}/${cleanService}` : `/s/${owner}/${repo}/${cleanService}`;
  const targetUrl = `${cleanBase}${expectedPrefix}${cleanPath}`;
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`Invalid target URL derived from path "${reqPath}".`);
  }
  if (parsed.origin !== baseOrigin) {
    throw new Error(`Target URL origin mismatch for request path "${reqPath}".`);
  }
  if (parsed.pathname !== expectedPrefix && !parsed.pathname.startsWith(`${expectedPrefix}/`)) {
    throw new Error(`Target URL escaped expected scope prefix for request path "${reqPath}".`);
  }
  return targetUrl;
}
function readBackupFileBounded(filePath, maxBytes = MAX_BACKUP_FILE_BYTES) {
  const st = fs8.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to read non-regular or symlinked backup file: ${filePath}`);
  }
  if (st.size < 0 || st.size > maxBytes) {
    throw new Error(`Backup file exceeds maximum allowed size (64 MiB): ${filePath}`);
  }
  const content = readBoundedRegularFile(filePath, maxBytes);
  if (content === null) {
    throw new Error(`Backup file exceeds maximum allowed size (64 MiB) or could not be read: ${filePath}`);
  }
  return content;
}
async function decryptBackupOffline(passphrase, bundleJson) {
  if (Buffer.byteLength(bundleJson, "utf8") > MAX_BACKUP_FILE_BYTES) {
    throw new Error("Backup payload exceeds maximum allowed size (64 MiB).");
  }
  const bundle = JSON.parse(bundleJson);
  if (!bundle || typeof bundle !== "object" || bundle.format !== "nooops-backup-v1" || bundle.kdf !== "PBKDF2-SHA256" && bundle.kdf !== "PBKDF2-SHA256-CHAINED") {
    throw new Error("Unsupported backup format");
  }
  if (typeof bundle.iterations !== "number" || !Number.isInteger(bundle.iterations) || bundle.iterations < MIN_BACKUP_PBKDF2_ITERATIONS || bundle.iterations > MAX_BACKUP_PBKDF2_ITERATIONS) {
    throw new Error(
      `Invalid backup KDF iterations (expected integer between ${MIN_BACKUP_PBKDF2_ITERATIONS} and ${MAX_BACKUP_PBKDF2_ITERATIONS}).`
    );
  }
  if (typeof bundle.salt_b64 !== "string" || typeof bundle.iv_b64 !== "string" || typeof bundle.ciphertext_b64 !== "string") {
    throw new Error("Malformed backup bundle fields");
  }
  const te = new TextEncoder();
  const salt = Buffer.from(bundle.salt_b64, "base64");
  const iv = Buffer.from(bundle.iv_b64, "base64");
  if (salt.length < 16) {
    throw new Error("Invalid backup salt length (expected >= 16 bytes).");
  }
  if (iv.length !== 12) {
    throw new Error("Invalid backup IV length (expected 12 bytes).");
  }
  let bits;
  if (bundle.kdf === "PBKDF2-SHA256-CHAINED") {
    const rounds = Math.max(1, Math.ceil(bundle.iterations / 1e5));
    const perRound = Math.min(1e5, Math.max(1, Math.floor(bundle.iterations / rounds)));
    let current = te.encode(passphrase);
    for (let i = 0; i < rounds; i++) {
      const baseKey = await webcrypto.subtle.importKey("raw", current, "PBKDF2", false, [
        "deriveBits"
      ]);
      bits = await webcrypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt, iterations: perRound },
        baseKey,
        256
      );
      current = new Uint8Array(bits);
    }
  } else {
    const baseKey = await webcrypto.subtle.importKey("raw", te.encode(passphrase), "PBKDF2", false, [
      "deriveBits"
    ]);
    bits = await webcrypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt,
        iterations: bundle.iterations
      },
      baseKey,
      256
    );
  }
  const aesKey = await webcrypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, [
    "decrypt"
  ]);
  const pt = await webcrypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: te.encode("nooops-backup-v1")
    },
    aesKey,
    Buffer.from(bundle.ciphertext_b64, "base64")
  );
  return new TextDecoder().decode(pt);
}
function buildDaemonRpcOpts(opts, env) {
  return {
    env: env ?? opts?.env ?? process.env,
    allowCustomSocket: opts?.allowCustomSocket,
    daemonPublicKeyPath: opts?.daemonPublicKeyPath,
    expectedPubKeyOwnerUid: opts?.expectedPubKeyOwnerUid,
    expectedDefaultSocket: opts?.expectedDefaultSocket,
    passwdPath: opts?.passwdPath,
    groupPath: opts?.groupPath,
    myUid: opts?.myUid
  };
}
function tryReadDaemonAdminToken(explicitPath) {
  const tokenPath = explicitPath ?? defaultDaemonPaths().adminTokenPath;
  const raw = readBoundedRegularFile(tokenPath, 4096);
  const trimmed = raw?.trim();
  return trimmed ? trimmed : void 0;
}
function maybeWarnUnsafeDefaultDaemonFallback(socketPath, probe, opts) {
  if (!socketPath || probe.available || !probe.socketPresent) return;
  const expectedDefault = opts?.expectedDefaultSocket ?? defaultDaemonPaths().socketPath;
  if (path8.resolve(socketPath) !== path8.resolve(expectedDefault)) return;
  const writeErr = opts?.stderrWrite ?? ((chunk) => process.stderr.write(chunk));
  const reason = sanitizeSingleLineText(probe.failureReason ?? "failed safety or health check");
  writeErr(
    `Warning: Found daemon socket at ${socketPath} that failed safety/health verification (${reason}); falling back to local credential storage.
`
  );
}
function resolveRuntimePaths(opts) {
  const sessionDir = opts?.sessionDir ?? SESSION_DIR;
  const sessionFile = opts?.sessionFile ?? path8.join(sessionDir, "session.json");
  return {
    sessionDir,
    sessionFile,
    env: opts?.env ?? process.env,
    keychain: opts?.keychain ?? osKeychainAdapter,
    scryptParams: opts?.scryptParams ?? DEFAULT_SCRYPT_PARAMS,
    fetchImpl: opts?.fetchImpl ?? fetch
  };
}
function writeJsonAtomic(filePath, data) {
  const dir = path8.dirname(filePath);
  const existed = fs8.existsSync(dir);
  fs8.mkdirSync(dir, { recursive: true, mode: 448 });
  if (!existed || path8.basename(dir) === "nooops") {
    try {
      fs8.chmodSync(dir, 448);
    } catch {
    }
  }
  const tmp = `${filePath}.tmp.${process.pid}.${crypto8.randomBytes(4).toString("hex")}`;
  try {
    fs8.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 384 });
    fs8.chmodSync(tmp, 384);
    fs8.renameSync(tmp, filePath);
  } finally {
    if (fs8.existsSync(tmp)) {
      fs8.rmSync(tmp, { force: true });
    }
  }
}
async function promptSecretStderr(promptText) {
  if (!process.stdin.isTTY) {
    const rl = readline2.createInterface({ input: process.stdin, output: process.stderr });
    try {
      return (await rl.question(promptText)).trimEnd();
    } finally {
      rl.close();
    }
  }
  return await new Promise((resolve5, reject) => {
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    let value = "";
    process.stderr.write(promptText);
    const cleanup = () => {
      stdin.removeListener("data", onData);
      if (typeof stdin.setRawMode === "function") {
        stdin.setRawMode(Boolean(wasRaw));
      }
      stdin.pause();
    };
    const onData = (chunk) => {
      const str = chunk.toString("utf8");
      for (const ch of str) {
        if (ch === "") {
          cleanup();
          process.stderr.write("\n");
          reject(new Error("Passphrase entry cancelled."));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve5(value);
          return;
        }
        if (ch === "\x7F" || ch === "\b") {
          if (value.length > 0) value = value.slice(0, -1);
          continue;
        }
        value += ch;
      }
    };
    if (typeof stdin.setRawMode === "function") {
      stdin.setRawMode(true);
    }
    stdin.resume();
    stdin.on("data", onData);
  });
}
async function promptNewPassphrase(promptFn) {
  const ask = promptFn ?? promptSecretStderr;
  const first = await ask("Create token passphrase (min 8 chars): ");
  if (!first || first.length < 8) {
    throw new Error("Passphrase must be at least 8 characters.");
  }
  const second = await ask("Confirm token passphrase: ");
  if (first !== second) {
    throw new Error("Passphrases did not match.");
  }
  return first;
}
async function fetchNoRedirects(url, init = {}, opts) {
  const parsed = new URL(url);
  normalizeTrustedServerUrl(parsed.origin);
  const fn = opts?.fetchImpl ?? fetch;
  let resp;
  try {
    resp = await fn(url, { ...init, redirect: "manual" });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(redactSecret(msg, opts?.redactToken));
  }
  if (opts?.rejectRedirects && resp.status >= 300 && resp.status < 400) {
    const loc = resp.headers.get("location") ?? "(none)";
    throw new Error(
      `Unexpected redirect (${resp.status}) to "${loc}" rejected to protect credentials.`
    );
  }
  return resp;
}
async function loadSessionMetadata(opts) {
  const { sessionDir, sessionFile, env, keychain } = resolveRuntimePaths(opts);
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  const envToken = loadTokenFromEnv(env);
  if (envToken) {
    const envUrl = env.NOOOPS_URL?.trim();
    const resolvedUrl = envUrl ? normalizeTrustedServerUrl(envUrl) : DEFAULT_URL;
    let parsedMeta = null;
    if (fs8.existsSync(sessionFile)) {
      try {
        parsedMeta = JSON.parse(fs8.readFileSync(sessionFile, "utf8"));
      } catch {
        parsedMeta = null;
      }
    }
    return {
      url: resolvedUrl,
      deviceId: typeof parsedMeta?.deviceId === "string" ? parsedMeta.deviceId : "(environment)",
      deviceToken: "",
      tokenStorage: "env",
      scopes: Array.isArray(parsedMeta?.scopes) ? parsedMeta.scopes : [],
      activeScope: env.NOOOPS_SCOPE?.trim() || parsedMeta?.activeScope || null,
      expiresAt: typeof parsedMeta?.expiresAt === "number" ? parsedMeta.expiresAt : null,
      legacyUnbound: false
    };
  }
  const hasSessionFile = fs8.existsSync(sessionFile);
  let parsed = null;
  if (hasSessionFile) {
    parsed = JSON.parse(fs8.readFileSync(sessionFile, "utf8"));
    parsed.url = normalizeTrustedServerUrl(parsed.url);
    parsed.activeScope = resolveAutoScope(parsed.activeScope, parsed.scopes ?? [], env).scope;
  }
  if (parsed?.tokenStorage === "systemd-daemon" || !parsed && socketPath && fs8.existsSync(socketPath) || parsed && process.platform === "linux" && !env.VITEST && socketPath && fs8.existsSync(socketPath)) {
    if (!socketPath) {
      throw new Error("nooopsd socket path is disabled.");
    }
    let dStatus = null;
    if (parsed?.tokenStorage === "systemd-daemon" || !parsed) {
      dStatus = await daemonRequest(
        socketPath,
        "status",
        {},
        void 0,
        buildDaemonRpcOpts(opts, env)
      );
    } else {
      try {
        const candidate = await daemonRequest(
          socketPath,
          "status",
          {},
          void 0,
          buildDaemonRpcOpts(opts, env)
        );
        if (candidate?.paired) dStatus = candidate;
      } catch {
        dStatus = null;
      }
    }
    if (dStatus) {
      if (!dStatus.paired || !dStatus.serverUrl || !dStatus.deviceId) {
        throw new Error("nooopsd is running but not paired. Run `nooops connect` first.");
      }
      const daemonUrl = normalizeTrustedServerUrl(dStatus.serverUrl);
      if (parsed) {
        if (parsed.url !== daemonUrl) {
          throw new Error(
            `Trusted server mismatch: session.json points to "${parsed.url}", but nooopsd is bound to "${daemonUrl}". Changing the server requires explicit re-pairing with \`nooops connect --url ${parsed.url}\`.`
          );
        }
        if (parsed.deviceId !== dStatus.deviceId) {
          throw new Error("Device identity mismatch between session.json and nooopsd.");
        }
      }
      return {
        url: daemonUrl,
        deviceId: dStatus.deviceId,
        deviceToken: "",
        tokenStorage: "systemd-daemon",
        scopes: parsed?.scopes ?? dStatus.scopes ?? [],
        activeScope: resolveAutoScope(parsed?.activeScope ?? null, parsed?.scopes ?? dStatus.scopes ?? [], env).scope,
        expiresAt: dStatus.expiresAt ?? parsed?.expiresAt ?? null,
        legacyUnbound: false,
        daemonProtectionMode: dStatus.protectionMode
      };
    }
  }
  if (!parsed) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }
  const storage = parsed.tokenStorage ?? "file";
  let legacyUnbound = storage === "file";
  if (storage === "keychain") {
    const cred = loadCredentialFromKeychain(sessionDir, keychain);
    if (cred) {
      verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
      legacyUnbound = cred.legacyUnbound;
    }
  }
  return {
    ...parsed,
    activeScope: resolveAutoScope(parsed.activeScope, parsed.scopes ?? [], env).scope,
    deviceToken: "",
    tokenStorage: storage,
    legacyUnbound
  };
}
async function loadSession(opts) {
  const { sessionDir, sessionFile, env, keychain } = resolveRuntimePaths(opts);
  const envToken = loadTokenFromEnv(env);
  if (envToken) {
    lastLoadedDeviceToken = envToken;
    const envUrl = env.NOOOPS_URL?.trim();
    const resolvedUrl = envUrl ? normalizeTrustedServerUrl(envUrl) : DEFAULT_URL;
    let parsedMeta = null;
    if (fs8.existsSync(sessionFile)) {
      try {
        parsedMeta = JSON.parse(fs8.readFileSync(sessionFile, "utf8"));
      } catch {
        parsedMeta = null;
      }
    }
    return {
      url: resolvedUrl,
      deviceId: typeof parsedMeta?.deviceId === "string" ? parsedMeta.deviceId : "(environment)",
      deviceToken: envToken,
      tokenStorage: "env",
      scopes: Array.isArray(parsedMeta?.scopes) ? parsedMeta.scopes : [],
      activeScope: env.NOOOPS_SCOPE?.trim() || parsedMeta?.activeScope || null,
      expiresAt: typeof parsedMeta?.expiresAt === "number" ? parsedMeta.expiresAt : null,
      legacyUnbound: false
    };
  }
  const hasSessionFile = fs8.existsSync(sessionFile);
  let parsed = null;
  if (hasSessionFile) {
    parsed = JSON.parse(fs8.readFileSync(sessionFile, "utf8"));
    parsed.url = normalizeTrustedServerUrl(parsed.url);
    parsed.activeScope = resolveAutoScope(parsed.activeScope, parsed.scopes ?? [], env).scope;
  }
  if (!parsed) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }
  const storage = parsed.tokenStorage ?? "file";
  if (storage === "systemd-daemon") {
    throw new Error(
      "Permanent device token is isolated inside nooopsd and cannot be exported directly."
    );
  }
  if (storage === "keychain") {
    const cred = loadCredentialFromKeychain(sessionDir, keychain);
    if (cred) {
      verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
      lastLoadedDeviceToken = cred.deviceToken;
      if (cred.legacyUnbound) {
        console.error(
          "Notice: your OS Keychain entry uses an older unbound format. Run `nooops migrate` to bind it to this server."
        );
      }
      return {
        ...parsed,
        deviceToken: cred.deviceToken,
        tokenStorage: "keychain",
        legacyUnbound: cred.legacyUnbound
      };
    }
    throw new Error("Device token missing from OS Keychain. Run `nooops connect` again.");
  }
  if (storage === "passphrase-file") {
    const ask = opts?.promptPassphrase ?? promptSecretStderr;
    const passphrase = await ask("Enter NoOops token passphrase: ");
    const cred = loadEncryptedCredential(passphrase, sessionDir);
    verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
    lastLoadedDeviceToken = cred.deviceToken;
    return {
      ...parsed,
      deviceToken: cred.deviceToken,
      tokenStorage: "passphrase-file",
      legacyUnbound: cred.legacyUnbound
    };
  }
  if (!parsed.deviceToken) {
    throw new Error("Device token missing from session. Run `nooops connect` again.");
  }
  lastLoadedDeviceToken = parsed.deviceToken;
  console.error(
    `Warning: using legacy unencrypted token in ${sessionFile}. Run \`nooops migrate\` to protect it.`
  );
  return {
    ...parsed,
    tokenStorage: "file",
    legacyUnbound: true
  };
}
function tokenStorageLabel(storage, opts) {
  return describeProtectionLevel(storage, {
    sessionDir: opts?.sessionDir ?? SESSION_DIR,
    sessionFile: opts?.sessionFile ?? SESSION_FILE,
    legacyUnbound: opts?.legacyUnbound,
    daemonProtectionMode: opts?.daemonProtectionMode
  });
}
async function saveNewPairing(session, opts) {
  const { sessionDir, sessionFile, env, keychain, scryptParams } = resolveRuntimePaths(opts);
  const trustedUrl = normalizeTrustedServerUrl(session.url);
  const strictKeychain = Boolean(opts?.keychainOnly || env.NOOOPS_KEYCHAIN_ONLY === "1");
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  const rpcOpts = buildDaemonRpcOpts(opts, env);
  if (!opts?.forcePassphrase && !strictKeychain && socketPath) {
    const daemonProbe = await probeDaemon(socketPath, rpcOpts);
    if (daemonProbe.available) {
      const adminToken = tryReadDaemonAdminToken(opts?.daemonAdminTokenPath);
      await daemonRequest(
        socketPath,
        "pair",
        {
          serverUrl: trustedUrl,
          deviceId: session.deviceId,
          deviceToken: session.deviceToken,
          scopes: session.scopes,
          expiresAt: session.expiresAt,
          confirmServerChange: true,
          ...adminToken ? { adminToken } : {}
        },
        void 0,
        rpcOpts
      );
      const verified = await daemonRequest(socketPath, "status", {}, void 0, rpcOpts);
      if (!verified.paired || verified.serverUrl !== trustedUrl || verified.deviceId !== session.deviceId) {
        throw new Error("nooopsd pairing verification failed.");
      }
      const toDisk2 = {
        url: trustedUrl,
        deviceId: session.deviceId,
        deviceToken: "",
        tokenStorage: "systemd-daemon",
        scopes: session.scopes,
        activeScope: session.activeScope,
        expiresAt: session.expiresAt
      };
      writeJsonAtomic(sessionFile, toDisk2);
      deleteEncryptedTokenFile(sessionDir);
      deleteTokenFromKeychain(sessionDir, keychain);
      return { storage: "systemd-daemon", daemonProtectionMode: verified.protectionMode };
    }
    if (!opts?.suppressDaemonFallbackWarning) {
      maybeWarnUnsafeDefaultDaemonFallback(socketPath, daemonProbe, opts);
    }
  }
  const payload = {
    version: 1,
    serverUrl: trustedUrl,
    deviceId: session.deviceId,
    deviceToken: session.deviceToken
  };
  if (!opts?.forcePassphrase && storeCredentialInKeychain(payload, sessionDir, keychain)) {
    const toDisk2 = {
      url: trustedUrl,
      deviceId: session.deviceId,
      deviceToken: "",
      tokenStorage: "keychain",
      scopes: session.scopes,
      activeScope: session.activeScope,
      expiresAt: session.expiresAt
    };
    writeJsonAtomic(sessionFile, toDisk2);
    deleteEncryptedTokenFile(sessionDir);
    return { storage: "keychain" };
  }
  if (strictKeychain) {
    throw new Error(
      "OS Keychain is unavailable and --keychain-only forbids encrypted file fallback. Enable your OS keyring (macOS Keychain, Windows DPAPI, or Linux secret-tool) or omit --keychain-only to use passphrase encryption."
    );
  }
  if (!opts?.forcePassphrase) {
    console.error("OS Keychain unavailable. Falling back to passphrase-encrypted local token storage.");
  }
  const passphrase = await promptNewPassphrase(opts?.promptPassphrase);
  storeEncryptedCredential(payload, passphrase, sessionDir, scryptParams);
  const toDisk = {
    url: trustedUrl,
    deviceId: session.deviceId,
    deviceToken: "",
    tokenStorage: "passphrase-file",
    scopes: session.scopes,
    activeScope: session.activeScope,
    expiresAt: session.expiresAt
  };
  writeJsonAtomic(sessionFile, toDisk);
  deleteTokenFromKeychain(sessionDir, keychain);
  return { storage: "passphrase-file" };
}
function updateSessionPreferences(updates, opts) {
  const { sessionFile, env } = resolveRuntimePaths(opts);
  const envToken = loadTokenFromEnv(env);
  if (envToken && !fs8.existsSync(sessionFile)) {
    const envUrl = env.NOOOPS_URL?.trim();
    const prefSession = {
      url: envUrl ? normalizeTrustedServerUrl(envUrl) : DEFAULT_URL,
      deviceId: "(environment)",
      deviceToken: "",
      tokenStorage: "env",
      scopes: [],
      activeScope: updates.activeScope,
      expiresAt: null
    };
    writeJsonAtomic(sessionFile, prefSession);
    return;
  }
  if (!fs8.existsSync(sessionFile)) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }
  const parsed = JSON.parse(fs8.readFileSync(sessionFile, "utf8"));
  parsed.url = normalizeTrustedServerUrl(parsed.url);
  parsed.activeScope = updates.activeScope;
  if (parsed.tokenStorage === "systemd-daemon" || parsed.tokenStorage === "keychain" || parsed.tokenStorage === "passphrase-file" || parsed.tokenStorage === "env") {
    parsed.deviceToken = "";
  }
  writeJsonAtomic(sessionFile, parsed);
}
async function migrateSessionStorage(opts) {
  const { sessionDir, sessionFile, env, keychain, scryptParams } = resolveRuntimePaths(opts);
  if (loadTokenFromEnv(env)) {
    throw new Error(
      "Cannot migrate while NOOOPS_DEVICE_TOKEN is set. Unset NOOOPS_DEVICE_TOKEN to migrate local session storage."
    );
  }
  if (!fs8.existsSync(sessionFile)) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }
  const rawSession = fs8.readFileSync(sessionFile, "utf8");
  const parsed = JSON.parse(rawSession);
  const trustedUrl = normalizeTrustedServerUrl(parsed.url);
  const prevStorage = parsed.tokenStorage ?? "file";
  const strictKeychain = Boolean(opts?.keychainOnly || env.NOOOPS_KEYCHAIN_ONLY === "1");
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  if (prevStorage === "systemd-daemon") {
    if (opts?.forcePassphrase || strictKeychain) {
      throw new Error(
        "Device token is isolated inside nooopsd and cannot be exported. Run `nooops connect` to re-pair in another store."
      );
    }
    const meta = await loadSessionMetadata(opts);
    return {
      status: "already_protected",
      storage: "systemd-daemon",
      daemonProtectionMode: meta.daemonProtectionMode
    };
  }
  const current = await loadSession(opts);
  const rpcOpts = buildDaemonRpcOpts(opts, env);
  const daemonProbe = !opts?.forcePassphrase && !strictKeychain && socketPath ? await probeDaemon(socketPath, rpcOpts) : { available: false };
  if (!daemonProbe.available) {
    maybeWarnUnsafeDefaultDaemonFallback(socketPath, daemonProbe, opts);
  }
  if (!opts?.forcePassphrase && !daemonProbe.available && prevStorage === "keychain" && !current.legacyUnbound) {
    return { status: "already_protected", storage: "keychain" };
  }
  if (opts?.forcePassphrase && prevStorage === "passphrase-file" && !current.legacyUnbound) {
    return { status: "already_protected", storage: "passphrase-file" };
  }
  const payload = {
    version: 1,
    serverUrl: trustedUrl,
    deviceId: current.deviceId,
    deviceToken: current.deviceToken
  };
  let targetStorage;
  let daemonProtectionMode;
  if (daemonProbe.available && socketPath) {
    const adminToken = tryReadDaemonAdminToken(opts?.daemonAdminTokenPath);
    await daemonRequest(
      socketPath,
      "pair",
      {
        serverUrl: trustedUrl,
        deviceId: current.deviceId,
        deviceToken: current.deviceToken,
        scopes: current.scopes,
        expiresAt: current.expiresAt,
        confirmServerChange: true,
        ...adminToken ? { adminToken } : {}
      },
      void 0,
      rpcOpts
    );
    const verified = await daemonRequest(socketPath, "status", {}, void 0, rpcOpts);
    if (!verified.paired || verified.serverUrl !== trustedUrl || verified.deviceId !== current.deviceId) {
      throw new Error("Migration aborted: nooopsd credential verification failed. Your existing session was left unchanged.");
    }
    targetStorage = "systemd-daemon";
    daemonProtectionMode = verified.protectionMode;
  } else if (!opts?.forcePassphrase && storeCredentialInKeychain(payload, sessionDir, keychain)) {
    targetStorage = "keychain";
  } else if (strictKeychain) {
    throw new Error(
      "Migration aborted: OS Keychain is unavailable and --keychain-only forbids encrypted file fallback. Your existing session was left unchanged."
    );
  } else {
    if (!opts?.forcePassphrase) {
      console.error("OS Keychain unavailable. Migrating to passphrase-encrypted token storage.");
    }
    const passphrase = await promptNewPassphrase(opts?.promptPassphrase);
    storeEncryptedCredential(payload, passphrase, sessionDir, scryptParams);
    targetStorage = "passphrase-file";
  }
  const nextSession = {
    url: trustedUrl,
    deviceId: current.deviceId,
    deviceToken: "",
    tokenStorage: targetStorage,
    scopes: current.scopes,
    activeScope: current.activeScope,
    expiresAt: current.expiresAt
  };
  writeJsonAtomic(sessionFile, nextSession);
  if (targetStorage === "systemd-daemon") {
    deleteEncryptedTokenFile(sessionDir);
    deleteTokenFromKeychain(sessionDir, keychain);
  } else if (targetStorage === "keychain" && prevStorage === "passphrase-file") {
    deleteEncryptedTokenFile(sessionDir);
  } else if (targetStorage === "passphrase-file" && prevStorage === "keychain") {
    deleteTokenFromKeychain(sessionDir, keychain);
  }
  return { status: "migrated", storage: targetStorage, daemonProtectionMode };
}
function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}
function detectLocalOs() {
  const plat = process.platform;
  if (plat === "darwin") return "macos";
  if (plat === "win32") {
    const build = Number(os5.release().split(".")[2] ?? 0);
    return build >= 22e3 ? "windows11" : "windows10";
  }
  if (plat === "freebsd" || plat === "openbsd" || plat === "netbsd") return plat;
  if (plat === "linux") {
    try {
      const osRelease = fs8.readFileSync("/etc/os-release", "utf8");
      const id = osRelease.match(/^ID=["']?([^"'\n]+)["']?/m)?.[1]?.trim().toLowerCase();
      const name = osRelease.match(/^NAME=["']?([^"'\n]+)["']?/m)?.[1]?.trim().toLowerCase();
      return id || name || "linux";
    } catch {
      return "linux";
    }
  }
  return plat;
}
async function inspectExistingPairing(opts) {
  const { sessionDir, sessionFile, env, keychain } = resolveRuntimePaths(opts);
  const envToken = loadTokenFromEnv(env);
  if (envToken) {
    const meta = await loadSessionMetadata(opts).catch(() => void 0);
    return { paired: true, session: meta };
  }
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  const hasSessionFile = fs8.existsSync(sessionFile);
  let parsed = null;
  if (hasSessionFile) {
    try {
      parsed = JSON.parse(fs8.readFileSync(sessionFile, "utf8"));
      parsed.url = normalizeTrustedServerUrl(parsed.url);
    } catch {
      return {
        paired: true,
        detail: `Existing session file at ${sessionFile} could not be parsed cleanly.`
      };
    }
  }
  if (parsed?.tokenStorage === "systemd-daemon" || !parsed && socketPath && fs8.existsSync(socketPath)) {
    if (!socketPath) {
      return { paired: false };
    }
    try {
      const dStatus = await daemonRequest(
        socketPath,
        "status",
        {},
        void 0,
        buildDaemonRpcOpts(opts, env)
      );
      if (!dStatus.paired || !dStatus.serverUrl || !dStatus.deviceId) {
        return { paired: false };
      }
      return {
        paired: true,
        session: {
          url: normalizeTrustedServerUrl(dStatus.serverUrl),
          deviceId: dStatus.deviceId,
          deviceToken: "",
          tokenStorage: "systemd-daemon",
          scopes: parsed?.scopes ?? dStatus.scopes ?? [],
          activeScope: parsed?.activeScope ?? null,
          expiresAt: dStatus.expiresAt ?? parsed?.expiresAt ?? null,
          legacyUnbound: false,
          daemonProtectionMode: dStatus.protectionMode
        }
      };
    } catch (err) {
      if (hasSessionFile && parsed) {
        return {
          paired: true,
          session: { ...parsed, deviceToken: "" },
          detail: err instanceof Error ? err.message : String(err)
        };
      }
      return { paired: false };
    }
  }
  if (!parsed) {
    return { paired: false };
  }
  const storage = parsed.tokenStorage ?? "file";
  if (storage === "keychain") {
    const cred = loadCredentialFromKeychain(sessionDir, keychain);
    if (!cred) return { paired: false };
    try {
      verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
    } catch (err) {
      return {
        paired: true,
        session: { ...parsed, deviceToken: "", tokenStorage: "keychain" },
        detail: err instanceof Error ? err.message : String(err)
      };
    }
    return {
      paired: true,
      session: { ...parsed, deviceToken: "", tokenStorage: "keychain", legacyUnbound: cred.legacyUnbound }
    };
  }
  if (storage === "passphrase-file") {
    if (!fs8.existsSync(path8.join(sessionDir, "token.enc"))) {
      return { paired: false };
    }
    return {
      paired: true,
      session: { ...parsed, deviceToken: "", tokenStorage: "passphrase-file", legacyUnbound: false }
    };
  }
  if (!parsed.deviceToken) {
    return { paired: false };
  }
  return {
    paired: true,
    session: { ...parsed, deviceToken: "", tokenStorage: "file", legacyUnbound: true }
  };
}
async function confirmRePairIfAlreadyConnected(targetUrl, opts) {
  const existing = await inspectExistingPairing(opts);
  if (!existing.paired) return true;
  const theme = createCliTheme(process.stderr, opts?.env ?? process.env);
  const writeErr = opts?.stderrWrite ?? ((chunk) => process.stderr.write(chunk));
  if (opts?.force) {
    writeErr(
      `${theme.warn} ${theme.amber("Already paired")} - continuing because ${theme.bright("--force")} was passed.
`
    );
    return true;
  }
  const sess = existing.session;
  const rows = [];
  if (sess) {
    rows.push(["Endpoint", theme.soft(sanitizeSingleLineText(sess.url))]);
    rows.push(["Device ID", theme.bright(sanitizeSingleLineText(sess.deviceId))]);
    rows.push([
      "Token store",
      tokenStorageLabel(sess.tokenStorage, {
        sessionDir: opts?.sessionDir,
        sessionFile: opts?.sessionFile,
        legacyUnbound: sess.legacyUnbound,
        daemonProtectionMode: sess.daemonProtectionMode
      })
    ]);
    rows.push([
      "Active scope",
      sess.activeScope ? theme.green(sanitizeSingleLineText(sess.activeScope)) : theme.muted("(none)")
    ]);
    rows.push([
      "Granted",
      sess.scopes.length > 0 ? sess.scopes.map((s) => sanitizeSingleLineText(s)).join(", ") : theme.muted("(environment or server managed)")
    ]);
    rows.push([
      "Expires",
      sess.expiresAt ? new Date(sess.expiresAt * 1e3).toISOString() : "until revoked"
    ]);
  }
  const lines = [
    ...formatKeyValues(rows, theme),
    ...existing.detail ? [theme.amber(existing.detail)] : [],
    "",
    theme.amber("This device already has an active NoOops pairing."),
    theme.muted("Re-pairing starts a new phone approval and replaces your local credentials"),
    theme.muted("(and rotates the server token if using the same device name).")
  ];
  if (sess && sess.url !== targetUrl) {
    lines.push(theme.amber(`Target server will also change: ${sess.url} -> ${targetUrl}`));
  }
  const panel = formatPanel(
    `${theme.warn} ${theme.bold(theme.amber("Device already paired"))}`,
    lines,
    {
      tone: "amber",
      footer: theme.muted("Tip: pass --force to skip this prompt."),
      theme
    }
  );
  writeErr(`
${panel}

`);
  const interactive = opts?.confirmPrompt ? true : opts?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
  if (!interactive) {
    throw new Error(
      `Device is already paired (${sess?.url ?? targetUrl}). Run \`nooops disconnect\` first or pass \`--force\` to re-pair.`
    );
  }
  let answer = "";
  if (opts?.confirmPrompt) {
    answer = await opts.confirmPrompt("  Re-pair this device anyway? [y/N]: ");
  } else {
    const rl = readline2.createInterface({ input: process.stdin, output: process.stderr });
    try {
      answer = await rl.question(`  ${theme.bright("Re-pair this device anyway?")} ${theme.muted("[y/N]:")} `);
    } finally {
      rl.close();
    }
  }
  const normalized = answer.trim().toLowerCase();
  if (normalized === "y" || normalized === "yes") {
    return true;
  }
  writeErr(`  ${theme.muted("Cancelled. Keeping existing pairing.")}
`);
  return false;
}
async function cmdConnect(args, opts) {
  const theme = createCliTheme(process.stderr, opts?.env ?? process.env);
  const writeErr = opts?.stderrWrite ?? ((chunk) => process.stderr.write(chunk));
  let url = DEFAULT_URL;
  let explicitUrl = false;
  let name = os5.hostname();
  let explicitName = false;
  const detectedOs = detectLocalOs();
  let signingKeyId;
  let scope;
  let keychainOnly = false;
  let forcePassphrase = false;
  let force = Boolean(opts?.force);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--url" && args[i + 1]) {
      url = args[++i];
      explicitUrl = true;
    } else if (args[i] === "--name" && args[i + 1]) {
      name = args[++i];
      explicitName = true;
    } else if (args[i] === "--scope" && args[i + 1]) scope = args[++i];
    else if (args[i] === "--openface-key") {
      signingKeyId = args[++i];
      if (!signingKeyId || !signingKeyPattern.test(signingKeyId)) throw new Error("Supply the signing Key ID from the Vault.");
      if (!explicitName) name = "OpenFace witness";
    } else if (args[i] === "--keychain-only") keychainOnly = true;
    else if (args[i] === "--passphrase") forcePassphrase = true;
    else if (args[i] === "--force" || args[i] === "--yes" || args[i] === "-y") force = true;
  }
  if (keychainOnly && forcePassphrase) {
    throw new Error("Cannot combine --keychain-only and --passphrase.");
  }
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const isInteractive = opts?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
  const promptLine = opts?.confirmPrompt ?? (async (question) => {
    const rl = readline2.createInterface({ input: process.stdin, output: process.stderr });
    try {
      return await rl.question(question);
    } finally {
      rl.close();
    }
  });
  const useWizard = isInteractive && !explicitUrl && !force;
  if (isInteractive && !signingKeyId && !keychainOnly && !forcePassphrase && opts?.daemonSocketPath === void 0) {
    const done = await offerOwnDaemon({ env: opts?.env ?? process.env, prompt: promptLine, writeErr });
    if (done) return;
  }
  if (useWizard) {
    const intro = renderMascotSideBySide(
      [
        `${theme.dot} ${theme.bold(theme.bright("NoOops Guided Setup"))}`,
        theme.muted("4 quick steps: Server -> Device -> Approve -> Ready")
      ],
      theme,
      process.stderr.columns ?? 100
    );
    writeErr(`
${intro}

`);
    writeErr(`${theme.green("[1/4]")} ${theme.bold(theme.bright("Choose your Vault"))}

`);
    const vault = await selectOption(
      "Vault Server",
      [
        {
          label: "NoOops Cloud",
          badge: "[recommended]",
          badgeTone: "green",
          description: "app.nooops.dev \xB7 managed Vault"
        },
        {
          label: "Self-hosted",
          description: "Connect to your own Vault server"
        }
      ],
      { ...opts, hint: "\u2191\u2193 Move \xB7 Enter Select \xB7 Esc Cancel" }
    );
    if (typeof vault !== "number") return;
    const isCloud = vault === 0;
    writeErr(`  ${theme.ok} ${theme.bright(isCloud ? "NoOops Cloud" : "Self-hosted")}
`);
    if (!isCloud) {
      const rawCustom = (await promptLine(`  Vault HTTPS URL: `)).trim();
      if (!rawCustom) {
        throw new Error("A self-hosted Vault URL is required.");
      }
      url = /^https?:\/\//i.test(rawCustom) ? rawCustom : `https://${rawCustom}`;
    } else {
      url = "https://app.nooops.dev";
    }
    url = normalizeTrustedServerUrl(url);
    try {
      const healthResp = await fetchNoRedirects(
        `${url}/api/health`,
        { method: "GET" },
        { rejectRedirects: true, fetchImpl }
      );
      if (!healthResp.ok) {
        throw new Error(`Vault returned HTTP ${healthResp.status}`);
      }
      const healthJson = await healthResp.json().catch(() => ({}));
      const svcNote = typeof healthJson.catalogueCount === "number" ? ` (${healthJson.catalogueCount} built-in services)` : "";
      writeErr(`  ${theme.ok} ${theme.green("Vault reachable")}${theme.muted(svcNote)}

`);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Could not reach ${url}/api/health (${detail}). Check your URL, HTTPS certificate, or server status.`);
    }
    if (!explicitName) {
      writeErr(`${theme.green("[2/4]")} ${theme.bold(theme.bright("Name this device"))} ${theme.muted("(shown in your dashboard)")}
`);
      const customName = (await promptLine(`  Name [${name}]: `)).trim();
      if (customName) name = customName;
      writeErr(`  ${theme.ok} ${theme.soft(name)}

`);
    }
  } else {
    url = normalizeTrustedServerUrl(url);
  }
  const shouldProceed = await confirmRePairIfAlreadyConnected(url, { ...opts, force });
  if (!shouldProceed) {
    return;
  }
  if (useWizard) {
    writeErr(`${theme.green("[3/4]")} ${theme.bold(theme.bright("Approve this device"))}
`);
  }
  if (signingKeyId) {
    const env = opts?.env ?? process.env;
    writeErr("  OpenFace requires a dedicated key with v1 + v2 compatibility enabled.\n");
    if (forcePassphrase) throw new Error("OpenFace needs noninteractive credential storage.");
    if (!keychainOnly && env.NOOOPS_KEYCHAIN_ONLY !== "1") {
      const socket = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
      const daemon = await probeDaemon(socket, buildDaemonRpcOpts(opts, env));
      if (daemon.available && !daemon.openFaceSigning) {
        throw new Error("Update nooopsd to a version with OpenFace signing before pairing.");
      }
      if (!daemon.available) keychainOnly = true;
    }
  }
  const startResp = await fetchNoRedirects(
    `${url}/api/device/start`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...scope ? { scope } : {}, os: detectedOs, signing_key_id: signingKeyId })
    },
    { rejectRedirects: true, fetchImpl }
  );
  if (!startResp.ok) {
    throw new Error(`Failed to start pairing (${startResp.status})`);
  }
  const start = await startResp.json();
  if (signingKeyId && start.signing_key_id !== signingKeyId) {
    throw new Error("This Vault needs an update to support single-key pairing.");
  }
  let parsedVerifyUri;
  try {
    parsedVerifyUri = new URL(start.verification_uri_complete);
  } catch {
    throw new Error("Server returned an invalid verification URL.");
  }
  if (parsedVerifyUri.origin !== url) {
    throw new Error(
      `Untrusted verification URL origin "${parsedVerifyUri.origin}" does not match "${url}".`
    );
  }
  const safeUserCode = sanitizeSingleLineText(start.user_code).trim();
  const safeConfirmationPhrase = sanitizeSingleLineText(start.confirmation_phrase).trim();
  if (!safeUserCode || !safeConfirmationPhrase) {
    throw new Error("Server returned an empty approval code or confirmation phrase.");
  }
  const pairingCard = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright("Pair this device on your phone"))}`,
    formatKeyValues(
      [
        ["Open URL", theme.soft(parsedVerifyUri.toString())],
        ["Code", theme.bold(theme.green(safeUserCode))],
        ["Phrase", theme.amber(safeConfirmationPhrase)]
      ],
      theme
    ),
    {
      tone: "green",
      footer: `${theme.wait} ${theme.muted("Waiting for approval...")}`,
      theme
    }
  );
  writeErr(`
${pairingCard}
`);
  let expectedStorageBackend;
  let warnedDaemonFallback = false;
  if (forcePassphrase) {
    expectedStorageBackend = "passphrase-file";
  } else {
    const curEnv = opts?.env ?? process.env;
    const socketPath = resolveDaemonSocketPath(curEnv, opts?.daemonSocketPath);
    const daemonProbe = await probeDaemon(socketPath, buildDaemonRpcOpts(opts, curEnv));
    if (daemonProbe.available) {
      expectedStorageBackend = "systemd-daemon";
    } else if (!keychainOnly && curEnv.NOOOPS_KEYCHAIN_ONLY !== "1") {
      maybeWarnUnsafeDefaultDaemonFallback(socketPath, daemonProbe, { ...opts, stderrWrite: writeErr });
      warnedDaemonFallback = true;
    }
  }
  const pollMs = opts?.startIntervalMs ?? Math.max(5, start.interval || 5) * 1e3;
  while (true) {
    await sleep(pollMs);
    const pollResp = await fetchNoRedirects(
      `${url}/api/device/poll`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          device_code: start.device_code,
          device_name: name,
          os: detectedOs,
          cli_version: CLI_VERSION,
          ...expectedStorageBackend ? { storage_backend: expectedStorageBackend } : {}
        })
      },
      { rejectRedirects: true, fetchImpl }
    );
    const data = await pollResp.json();
    if (data.status === "pending" || data.status === "slow_down") continue;
    if (data.status === "approved" && data.device_token && data.device_id) {
      const scopes = (data.scopes ?? []).map((s) => sanitizeSingleLineText(String(s)).trim()).filter(Boolean);
      const defaultScope = scopes.find((s) => s.includes("/")) ?? null;
      const saved = await saveNewPairing(
        {
          url,
          deviceId: sanitizeSingleLineText(data.device_id).trim() || data.device_id,
          deviceToken: data.device_token,
          scopes,
          activeScope: defaultScope,
          expiresAt: data.expires_at ?? null
        },
        { ...opts, stderrWrite: writeErr, keychainOnly, forcePassphrase, suppressDaemonFallbackWarning: warnedDaemonFallback }
      );
      const storageLabel = tokenStorageLabel(saved.storage, {
        ...opts,
        daemonProtectionMode: saved.daemonProtectionMode
      });
      if (useWizard) {
        writeErr(`
${theme.green("[4/4]")} ${theme.bold(theme.green("Connected and ready!"))}
`);
      }
      const connectedCard = formatPanel(
        `${theme.ok} ${theme.bold(theme.green("Device paired"))}`,
        formatKeyValues(
          [
            ...url === "https://app.nooops.dev" || url === "https://nooops.dev" ? [] : [["Server", theme.soft(sanitizeSingleLineText(url))]],
            ["Allowed repos", scopes.length ? scopes.map((s) => sanitizeSingleLineText(s)).join(", ") : theme.muted("(none)")],
            ["Token storage", storageLabel],
            [
              "Active scope",
              defaultScope ? theme.green(sanitizeSingleLineText(defaultScope)) : theme.amber("not set - run `nooops use <owner/repo>`")
            ]
          ],
          theme
        ),
        {
          tone: "green",
          footer: theme.muted(signingKeyId ? "Ready for an OpenFace dry run." : "Next: run `nooops setup --agent claude-code` or `nooops status`."),
          theme
        }
      );
      writeErr(`
${connectedCard}
`);
      return;
    }
    throw new Error(`Pairing failed: ${sanitizeSingleLineText(String(data.status ?? data.error ?? "unknown"))}`);
  }
}
function cmdUse(args) {
  const scope = args[0];
  if (!scope) {
    throw new Error("Usage: nooops use <owner/repo[/env]>");
  }
  validateScope(scope);
  updateSessionPreferences({ activeScope: scope });
  const theme = createCliTheme(process.stdout);
  console.log(`${theme.ok} Active scope: ${theme.green(scope)}`);
}
async function cmdStatus() {
  const sess = await loadSessionMetadata();
  const theme = createCliTheme(process.stdout);
  const storeText = tokenStorageLabel(sess.tokenStorage, {
    legacyUnbound: sess.legacyUnbound,
    daemonProtectionMode: sess.daemonProtectionMode
  });
  const cols = process.stdout.columns ?? 100;
  const rows = [
    ["Version", CLI_VERSION, theme.bright],
    ["Endpoint", sanitizeSingleLineText(sess.url), theme.soft],
    ["Device ID", sanitizeSingleLineText(sess.deviceId), theme.bright],
    ["Token store", storeText],
    [
      "Active scope",
      sess.activeScope ? sanitizeSingleLineText(sess.activeScope) : "(none - run `nooops use <owner/repo>`)",
      sess.activeScope ? theme.green : theme.amber
    ],
    [
      "Granted",
      sess.scopes.length > 0 ? sess.scopes.map((s) => sanitizeSingleLineText(s)).join(", ") : "(managed by environment or server)",
      sess.scopes.length > 0 ? void 0 : theme.muted
    ],
    [
      "Expires",
      sess.expiresAt ? new Date(sess.expiresAt * 1e3).toISOString() : "until revoked",
      sess.expiresAt ? void 0 : theme.green
    ]
  ];
  console.log("");
  if (theme.color && theme.trueColor && cols >= HERO_MIN_COLUMNS) {
    const rightWidth = HERO_TEXT_WIDTH;
    const hero = renderMascotSideBySide(
      [
        `${theme.dot} ${theme.bold(theme.bright("NoOops Device Status"))}`,
        ...formatWrappedKeyValues(rows, theme, rightWidth)
      ],
      theme,
      cols
    );
    console.log(hero);
  } else {
    const mascotHeader = renderMascotSideBySide(
      [
        `${theme.bold(theme.bright("NoOops"))} ${theme.green("CLI")} ${theme.muted(`\xB7 v${CLI_VERSION}`)}`,
        theme.soft(sess.url),
        `${theme.dot} ${theme.bright("Device Status")}`
      ],
      theme,
      cols
    );
    console.log(mascotHeader);
    console.log("");
    console.log(formatWrappedKeyValues(rows, theme, Math.max(40, cols - 2)).join("\n"));
  }
  console.log("");
  for (const line of wrapMessage("Saved locally. Check Access \u2192 Devices on nooops.dev for live policy & revocation.", process.stdout, { indent: 0 })) {
    console.log(theme.muted(line));
  }
}
async function cmdMigrate(args) {
  const keychainOnly = args.includes("--keychain-only");
  const forcePassphrase = args.includes("--passphrase");
  if (keychainOnly && forcePassphrase) {
    throw new Error("Cannot combine --keychain-only and --passphrase.");
  }
  const res = await migrateSessionStorage({ keychainOnly, forcePassphrase });
  const label = tokenStorageLabel(res.storage, { daemonProtectionMode: res.daemonProtectionMode });
  const theme = createCliTheme(process.stdout);
  if (res.status === "already_protected") {
    const lines = wrapMessage(label, process.stdout, { prefixWidth: 21 });
    console.log(`${theme.dot} Already protected: ${theme.green(lines[0])}`);
    for (const line of lines.slice(1)) console.log(theme.green(line));
  } else {
    const lines = wrapMessage(label, process.stdout, { prefixWidth: 37 });
    console.log(`${theme.ok} Migration complete! Token storage: ${theme.green(lines[0])}`);
    for (const line of lines.slice(1)) console.log(theme.green(line));
  }
}
async function cmdEnv(args, opts) {
  let allowDeviceToken = false;
  const meta = await loadSessionMetadata(opts);
  const errTheme = createCliTheme(process.stderr);
  let scope = meta.activeScope;
  let shell = process.platform === "win32" ? "powershell" : "sh";
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--scope" && args[i + 1]) scope = args[++i];
    else if (args[i] === "--shell" && args[i + 1]) {
      const val = args[++i];
      if (val !== "sh" && val !== "powershell") {
        throw new Error('Invalid --shell value. Expected "sh" or "powershell".');
      }
      shell = val;
    } else if (args[i] === "--allow-device-token") {
      allowDeviceToken = true;
    } else {
      throw new Error("Usage: nooops env [--scope owner/repo] [--shell sh|powershell] [--allow-device-token]");
    }
  }
  if (!scope) {
    throw new Error("No active scope set. Run `nooops use <owner/repo>` or pass `--scope owner/repo`.");
  }
  scope = scope.trim();
  validateScope(scope);
  let output;
  if (meta.tokenStorage === "systemd-daemon") {
    const socketPath = resolveDaemonSocketPath(opts?.env, opts?.daemonSocketPath);
    if (!socketPath) throw new Error("nooopsd socket path is disabled.");
    const minted = await daemonRequest(socketPath, "mint_local_env", { scope }, void 0, buildDaemonRpcOpts(opts));
    output = buildEnvExports(minted.localBaseUrl, minted.scope, minted.localToken, shell);
    if (process.stderr.isTTY) {
      const note = wrapMessage(
        "Using short-lived single-scope local proxy token (permanent token remains isolated inside nooopsd).",
        process.stderr,
        { prefixWidth: 2 }
      );
      console.error(`${errTheme.ok} ${errTheme.muted(note[0])}`);
      for (const line of note.slice(1)) console.error(errTheme.muted(line));
    }
  } else {
    if (!allowDeviceToken) {
      throw new Error(
        "Device token export blocked. Programs in this shell could use every granted scope. Use nooops call, nooops mcp or a nooopsd session. To accept this risk in a trusted shell, run nooops env --allow-device-token."
      );
    }
    const sess = await loadSession(opts);
    output = buildEnvExports(sess.url, scope, sess.deviceToken, shell);
    console.error(
      process.stderr.isTTY ? `${errTheme.warn} ${errTheme.amber("Exporting raw device token because nooopsd is not active. Install nooopsd for short-lived loopback tokens.")}` : "[nooops] Warning: Exporting raw device token because nooopsd is not active. Install nooopsd for short-lived loopback tokens."
    );
  }
  process.stdout.write(`${output}
`);
  if (process.stderr.isTTY) {
    const flag = meta.tokenStorage === "systemd-daemon" ? "" : " --allow-device-token";
    const command = `nooops env --scope ${scope} --shell ${shell}${flag}`;
    console.error(errTheme.muted(shell === "powershell" ? `
# Apply in PowerShell: $exports = ${command} | Out-String; if ($LASTEXITCODE -eq 0) { Invoke-Expression $exports }` : `
# Apply in shell: exports="$(${command})" && eval "$exports" && unset exports`));
  }
}
function cmdInit(args) {
  const hookOnly = args.includes("--hook-only");
  const cwd = process.cwd();
  const theme = createCliTheme(process.stdout);
  const lines = [];
  if (!hookOnly) {
    const findings = scanSecretFiles(cwd);
    if (findings.length === 0) {
      lines.push(
        `${theme.ok} ${theme.bright("Secret scan:")} no supported key patterns matched in the files scanned.`
      );
      lines.push(theme.muted("   Other secrets may still be present."));
    } else {
      lines.push(
        `${theme.warn} ${theme.amber(`Secret scan: found ${findings.length} possible key(s) on disk:`)}`
      );
      for (const f of findings) {
        const safeKeyName = sanitizeSingleLineText(f.keyName).trim() || f.suggestedService.toUpperCase() + "_API_KEY";
        lines.push(
          `   ${theme.muted("\u2022")} ${theme.soft(`${sanitizeSingleLineText(f.file)}:${f.line}`)}  ${theme.bright(safeKeyName)} (${theme.muted(sanitizeSingleLineText(f.maskedPreview))}) -> ${theme.green(f.suggestedService)}`
        );
      }
      lines.push(theme.amber("   Review each match. Move keys into the vault and rotate any that were exposed."));
    }
  }
  const hookRes = installPreCommitHook(cwd);
  if (hookRes.status === "installed") {
    lines.push(`${theme.ok} ${theme.bright("Pre-commit hook installed:")} ${theme.soft(hookRes.hookPath ?? "")}`);
  } else if (hookRes.status === "already_installed") {
    lines.push(`${theme.dot} ${theme.bright("Pre-commit hook already present:")} ${theme.muted(hookRes.hookPath ?? "")}`);
  } else {
    lines.push(`${theme.muted("\u2022 Pre-commit hook skipped: not inside a git repository.")}`);
  }
  console.log(
    formatPanel(`${theme.dot} ${theme.bold(theme.bright("NoOops Repo Guard"))}`, lines, {
      tone: "green",
      theme
    })
  );
}
function formatProxyErrorMessage(rawBody) {
  if (!rawBody) return null;
  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const err = parsed.error;
  if (typeof err === "string" && err.trim().length > 0) {
    return err.trim();
  }
  if (err && typeof err === "object") {
    const errObj = err;
    if ((errObj.type === "nooops_blocked" || errObj.type === "nooops_approval") && typeof errObj.message === "string" && errObj.message.trim().length > 0) {
      return errObj.message.trim();
    }
  }
  return null;
}
async function cmdCall(args, localScope) {
  const [service, method, reqPath, ...rest] = args;
  if (!service || !method || !reqPath) {
    throw new Error("Usage: nooops call <service> <METHOD> <path> [--data JSON|@file]");
  }
  let body;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--data" && rest[i + 1]) {
      const raw = rest[++i];
      body = raw.startsWith("@") ? fs8.readFileSync(raw.slice(1), "utf8") : raw;
    }
  }
  const meta = localScope ? { activeScope: localScope, tokenStorage: "systemd-daemon" } : await loadSessionMetadata();
  if (!meta.activeScope) {
    throw new Error("No active scope set. Run `nooops use <owner/repo>` first.");
  }
  const errTheme = createCliTheme(process.stderr);
  const printHttpStatus = (status, statusText, location) => {
    const label = `${status} ${statusText}`;
    if (status >= 300 && status < 400) {
      console.error(`${errTheme.warn} ${errTheme.amber(label)} ${errTheme.muted(`(redirect not followed: ${location ?? "(none)"})`)}`);
    } else if (status >= 200 && status < 300) {
      console.error(`${errTheme.ok} ${errTheme.green(label)}`);
    } else {
      console.error(`${errTheme.err} ${errTheme.red(label)}`);
    }
  };
  if (meta.tokenStorage === "systemd-daemon") {
    const socketPath = resolveDaemonSocketPath(process.env);
    if (!socketPath) throw new Error("nooopsd socket path is disabled.");
    const res = await daemonRequest(socketPath, localScope ? "direct_call" : "call", {
      scope: meta.activeScope,
      service,
      method: method.toUpperCase(),
      path: reqPath,
      body
    }, localScope ? 12e4 : void 0);
    printHttpStatus(res.status, res.statusText, res.location);
    if (res.status < 200 || res.status >= 300) {
      const proxyErr = formatProxyErrorMessage(res.body);
      if (proxyErr) {
        console.error(`${errTheme.err} ${errTheme.red(proxyErr)}`);
      }
      process.exitCode = 1;
    }
    process.stdout.write(res.body);
    return;
  }
  const sess = await loadSession();
  const headers = {
    authorization: `Bearer ${sess.deviceToken}`
  };
  if (body !== void 0) headers["content-type"] = "application/json";
  const targetUrl = buildCallUrl(sess.url, sess.activeScope, service, reqPath);
  const resp = await fetchNoRedirects(
    targetUrl,
    {
      method: method.toUpperCase(),
      headers,
      body
    },
    { redactToken: sess.deviceToken }
  );
  const text = await resp.text();
  printHttpStatus(resp.status, resp.statusText, resp.headers.get("location"));
  if (!resp.ok) {
    const proxyErr = formatProxyErrorMessage(text);
    if (proxyErr) {
      console.error(`${errTheme.err} ${errTheme.red(proxyErr)}`);
    }
    process.exitCode = 1;
  }
  process.stdout.write(text);
}
async function cmdDisconnect(args, opts) {
  const { sessionDir, sessionFile, env, keychain, fetchImpl } = resolveRuntimePaths(opts);
  const localOnly = args.includes("--local-only");
  const keepAgentConfig = args.includes("--keep-agent-config");
  let serverRevoked = false;
  let handledByDaemon = false;
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  if (socketPath && fs8.existsSync(socketPath)) {
    const meta = await loadSessionMetadata(opts).catch(() => null);
    if (!meta || meta.tokenStorage === "systemd-daemon") {
      const adminToken = tryReadDaemonAdminToken(opts?.daemonAdminTokenPath);
      try {
        const res = await daemonRequest(
          socketPath,
          "disconnect",
          { localOnly, ...adminToken ? { adminToken } : {} },
          void 0,
          buildDaemonRpcOpts(opts, env)
        );
        serverRevoked = res.revoked;
        handledByDaemon = true;
      } catch (err) {
        const code = err?.code;
        if (code === "ENOENT" || code === "ECONNREFUSED") {
          handledByDaemon = false;
        } else {
          throw err;
        }
      }
    }
  }
  if (!handledByDaemon && !localOnly && (fs8.existsSync(sessionFile) || loadTokenFromEnv(env))) {
    let loadedToken = null;
    try {
      const sess = await loadSession(opts);
      loadedToken = sess.deviceToken;
      const resp = await fetchNoRedirects(
        `${normalizeTrustedServerUrl(sess.url)}/api/device/disconnect`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${sess.deviceToken}` }
        },
        { rejectRedirects: true, redactToken: loadedToken, fetchImpl }
      );
      serverRevoked = resp.ok && (await resp.json()).revoked === true;
    } catch {
      serverRevoked = false;
    }
  }
  deleteTokenFromKeychain(sessionDir, keychain);
  deleteEncryptedTokenFile(sessionDir);
  if (fs8.existsSync(sessionFile)) {
    fs8.unlinkSync(sessionFile);
  }
  const theme = createCliTheme(process.stdout, env);
  if (localOnly) {
    console.log(`${theme.warn} Local session cleared. This does not revoke server device access.`);
  } else if (serverRevoked) {
    console.log(`${theme.ok} Disconnected and revoked server device grant.`);
  } else {
    console.log(`${theme.warn} Local session cleared. Server revocation unconfirmed - check Access \u2192 Devices.`);
  }
  if (!keepAgentConfig) {
    const restored = restoreAgentSetup({ configDir: sessionDir, homeDir: opts?.homeDir ?? os5.homedir() });
    if (restored.removedFiles.length > 0 || restored.restoredFiles.length > 0) {
      console.log(`${theme.ok} Restored agent config:`);
      for (const p of restored.removedFiles) {
        console.log(`  ${theme.muted("removed")}  ${theme.soft(p)}`);
      }
      for (const p of restored.restoredFiles) {
        console.log(`  ${theme.muted("restored")} ${theme.soft(p)}`);
      }
    }
  }
}
async function cmdRecover(args) {
  const file = args[0];
  if (!file) throw new Error("Usage: nooops recover <backup-file>");
  const bundleJson = readBackupFileBounded(file, MAX_BACKUP_FILE_BYTES);
  console.error("Recovery prints decrypted secrets. Use a private terminal and keep the output private.");
  const passphrase = await promptSecretStderr("Backup passphrase: ");
  const plaintext = await decryptBackupOffline(passphrase, bundleJson);
  const safeOut = process.stdout.isTTY ? plaintext.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "") : plaintext;
  process.stdout.write(`${safeOut}
`);
}
var NOOOPS_SKILL_MD = `---
name: nooops
description: Use a paired NoOops device to call external APIs without requesting the provider key. Use whenever you need to call OpenAI, GitHub, Stripe, Resend, Cloudflare, or any API stored in the user's NoOops vault.
---

# NoOops Credential Broker

Never read \`.env\`, \`secrets.md\`, or ask the user for raw API keys.

Only perform actions the user requested. Device permissions alone do not establish user intent. Do not print or share device tokens.

## Workflow
1. Check active scope and saved grants with \`nooops_status\` (or \`nooops status\`).
2. Switch repo/environment scope if needed with \`nooops_use\` (or \`nooops use <owner/repo>\`).
3. Make API calls with \`nooops_call\` (or \`nooops call <service> <METHOD> <path> [--data JSON]\`).
   - NoOops injects the real credential outbound on the wire and returns the upstream response.
`;
function cmdSetup(args) {
  let agent;
  let dryRun = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--agent") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --agent. Expected one of: claude-code, cursor, codex, opencode, all.");
      }
      agent = next;
      i++;
    } else if (arg.startsWith("--agent=")) {
      agent = arg.slice("--agent=".length);
      if (!agent) {
        throw new Error("Missing value for --agent. Expected one of: claude-code, cursor, codex, opencode, all.");
      }
    } else {
      throw new Error(`Unknown option for setup: "${arg}".`);
    }
  }
  const scriptPath = process.argv[1] ?? "";
  const mcpArgs = scriptPath && (scriptPath.endsWith(".mjs") || scriptPath.endsWith(".js")) ? [path8.resolve(scriptPath), "mcp"] : ["mcp"];
  const mcpCmd = mcpArgs.length === 2 ? process.execPath : "nooops";
  const result = runAgentSetup({
    agent,
    dryRun,
    homeDir: os5.homedir(),
    configDir: SESSION_DIR,
    skillMarkdown: NOOOPS_SKILL_MD,
    command: mcpCmd,
    args: mcpArgs
  });
  const theme = createCliTheme(process.stdout);
  if (result.dryRun) {
    console.log(
      `${theme.dot} ${theme.bold(theme.bright("Dry run - planned NoOops Skill & MCP changes"))} ${theme.muted(`(${result.agents.join(", ")})`)}:`
    );
    for (const action of result.actions) {
      console.log(
        `  ${theme.amber(action.operation.padEnd(6))} ${theme.soft(action.filePath)} ${theme.muted(`(${action.agent}: ${action.description})`)}`
      );
    }
    return;
  }
  console.log(
    `${theme.ok} ${theme.bold(theme.bright("Configured NoOops Skill & MCP"))} ${theme.muted(`(${result.agents.join(", ")})`)}:`
  );
  for (const p of result.written) {
    console.log(`  ${theme.green("\u2022")} ${theme.soft(p)}`);
  }
}
async function cmdMcp() {
  const rl = readline2.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const send = (msg) => {
    process.stdout.write(`${JSON.stringify(msg)}
`);
  };
  let mcpActiveScope = process.env.NOOOPS_SCOPE?.trim() || null;
  let mcpScopeInitialized = mcpActiveScope !== null;
  let mcpLoadedToken = loadTokenFromEnv();
  const resolveMcpScope = (metaActiveScope) => {
    if (!mcpScopeInitialized) {
      mcpActiveScope = metaActiveScope;
      mcpScopeInitialized = true;
    }
    return mcpActiveScope;
  };
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const { id, method, params } = req;
    if (method === "notifications/initialized" || id === void 0) {
      continue;
    }
    if (method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "nooops", version: CLI_VERSION }
        }
      });
      continue;
    }
    if (method === "tools/list") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "nooops_status",
              description: "Show the endpoint, active scope and locally saved grants. Current access may differ.",
              inputSchema: { type: "object", properties: {} }
            },
            {
              name: "nooops_use",
              description: "Set the active NoOops repository/environment scope (owner/repo[/env]).",
              inputSchema: {
                type: "object",
                properties: { scope: { type: "string", description: "Scope like owner/repo or owner/repo/env" } },
                required: ["scope"]
              }
            },
            {
              name: "nooops_call",
              description: "Call an external API through NoOops so NoOops injects the real credential outbound.",
              inputSchema: {
                type: "object",
                properties: {
                  service: { type: "string", description: "Service id (e.g. openai, github, stripe, resend)" },
                  method: { type: "string", description: "Choose the documented HTTP method for the requested operation and path. Respect vault restrictions. Never retry with a different method to bypass a denial." },
                  path: { type: "string", description: "Upstream request path starting with /" },
                  body: { type: "string", description: "Optional JSON request body string" }
                },
                required: ["service", "method", "path"]
              }
            }
          ]
        }
      });
      continue;
    }
    if (method === "tools/call") {
      const toolName = String(params?.name ?? "");
      const args = params?.arguments ?? {};
      try {
        if (toolName === "nooops_status") {
          const sess = await loadSessionMetadata();
          const effectiveScope = resolveMcpScope(sess.activeScope);
          send({
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      endpoint: sess.url,
                      deviceId: sess.deviceId,
                      tokenStore: tokenStorageLabel(sess.tokenStorage, {
                        legacyUnbound: sess.legacyUnbound,
                        daemonProtectionMode: sess.daemonProtectionMode
                      }),
                      activeScope: effectiveScope,
                      grantedScopes: sess.scopes,
                      expiresAt: sess.expiresAt ? new Date(sess.expiresAt * 1e3).toISOString() : "until revoked"
                    },
                    null,
                    2
                  )
                }
              ]
            }
          });
        } else if (toolName === "nooops_use") {
          if (process.env.NOOOPS_SCOPE?.trim()) {
            throw new Error("Scope is pinned by NOOOPS_SCOPE for this session and cannot be changed via nooops_use.");
          }
          const scope = String(args.scope ?? "").trim();
          validateScope(scope);
          mcpActiveScope = scope;
          mcpScopeInitialized = true;
          send({
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: `Active scope set to: ${scope}` }] }
          });
        } else if (toolName === "nooops_call") {
          const meta = await loadSessionMetadata();
          const effectiveScope = resolveMcpScope(meta.activeScope);
          if (!effectiveScope) throw new Error("No active scope set. Call nooops_use first.");
          const body = typeof args.body === "string" && args.body.length > 0 ? args.body : void 0;
          const methodName = String(args.method ?? "GET").toUpperCase();
          if (meta.tokenStorage === "systemd-daemon") {
            const socketPath = resolveDaemonSocketPath(process.env);
            if (!socketPath) throw new Error("nooopsd socket path is disabled.");
            const res = await daemonRequest(socketPath, "call", {
              scope: effectiveScope,
              service: String(args.service ?? ""),
              method: methodName,
              path: String(args.path ?? ""),
              body
            });
            const locationNote = res.status >= 300 && res.status < 400 ? ` (redirect not followed: ${res.location ?? "(none)"})` : "";
            const isError = res.status < 200 || res.status >= 300;
            const proxyErr = isError ? formatProxyErrorMessage(res.body) : null;
            send({
              jsonrpc: "2.0",
              id,
              result: {
                isError,
                content: [{ type: "text", text: `${res.status} ${res.statusText}${locationNote}
${proxyErr ? `${proxyErr}
` : ""}${res.body}` }]
              }
            });
          } else {
            const sess = await loadSession();
            mcpLoadedToken = sess.deviceToken;
            const targetUrl = buildCallUrl(
              sess.url,
              effectiveScope,
              String(args.service ?? ""),
              String(args.path ?? "")
            );
            const headers = { authorization: `Bearer ${sess.deviceToken}` };
            if (body) headers["content-type"] = "application/json";
            const resp = await fetchNoRedirects(
              targetUrl,
              {
                method: methodName,
                headers,
                body
              },
              { redactToken: sess.deviceToken }
            );
            const text = await resp.text();
            const locationNote = resp.status >= 300 && resp.status < 400 ? ` (redirect not followed: ${resp.headers.get("location") ?? "(none)"})` : "";
            const isError = !resp.ok;
            const proxyErr = isError ? formatProxyErrorMessage(text) : null;
            send({
              jsonrpc: "2.0",
              id,
              result: {
                isError,
                content: [{ type: "text", text: `${resp.status} ${resp.statusText}${locationNote}
${proxyErr ? `${proxyErr}
` : ""}${text}` }]
              }
            });
          }
        } else {
          send({
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${toolName}` }
          });
        }
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        const safeMsg = redactSecret(
          redactSecret(redactSecret(rawMsg, mcpLoadedToken), lastLoadedDeviceToken),
          loadTokenFromEnv()
        );
        send({
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: safeMsg }]
          }
        });
      }
      continue;
    }
    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${String(method)}` }
    });
  }
}
function formatHelpText(stream = process.stdout, topic = "all", env = process.env) {
  const theme = createCliTheme(stream, env);
  const helpCols = stream.columns ?? process.stdout.columns ?? 100;
  const cmdRow = (cmd, desc) => formatHelpRow(cmd, desc, 46, helpCols, theme.green, theme.muted);
  const envRow = (name, desc) => formatHelpRow(name, desc, 23, helpCols, theme.soft, theme.muted);
  const brandLine = `${theme.bold(theme.bright("NoOops"))} ${theme.green("CLI")} ${theme.muted(`\xB7 v${CLI_VERSION}`)}`;
  const heroLines = [
    brandLine,
    theme.muted("API key vault & outbound credential proxy"),
    theme.muted("for AI and apps."),
    theme.soft("https://nooops.dev")
  ];
  const header = renderMascotSideBySide(
    topic === "overview" && !theme.color ? [brandLine] : heroLines,
    theme,
    helpCols
  );
  if (topic === "overview") {
    const quickRow = (cmd, desc) => formatHelpRow(cmd, desc, 22, helpCols, theme.green, theme.muted);
    const topicsLine = ["device", "agents", "api", "ssh", "openface", "maintenance", "env", "all"].map((t) => theme.soft(t)).join(theme.muted("  \xB7  "));
    const lines = [
      header,
      "",
      quickRow("nooops", "Open the interactive menu"),
      quickRow("nooops connect", "Pair this device with your Vault"),
      quickRow("nooops status", "Check device pairing & active scope"),
      quickRow("nooops use owner/repo", "Select an active project scope"),
      "",
      `  ${theme.bold(theme.bright("More:"))} ${theme.green("nooops help <topic>")}`,
      `  ${topicsLine}`
    ];
    return theme.color ? `
${lines.join("\n")}` : lines.join("\n");
  }
  const sections = {
    openface: [
      theme.bold(theme.bright("OpenFace Witness")),
      cmdRow("nooops connect --openface-key ID", "Pair a dedicated key with OpenFace compatibility (v1 + v2)"),
      cmdRow("nooops sign openface ID", "Read an OpenFace signing request from stdin")
    ],
    device: [
      theme.bold(theme.bright("Setup & Pairing")),
      cmdRow("nooops connect [--force] [--url URL]", "Pair this device via phone approval"),
      cmdRow("nooops use <owner/repo[/env]>", "Set active project scope"),
      cmdRow("nooops status", "Show device details and token protection level"),
      cmdRow("nooops migrate [--keychain-only|--passphrase]", "Upgrade legacy token storage"),
      cmdRow("nooops disconnect [--local-only] [--keep-agent-config]", "Clear local session, revoke & restore agent config")
    ],
    api: [
      theme.bold(theme.bright("Using Secrets")),
      cmdRow("nooops call <service> <METHOD> <path>", "Call an upstream API through NoOops"),
      cmdRow("nooops local env|call <scope> <service> ...", "Direct provider execution via nooopsd"),
      cmdRow("nooops env [--scope ...] [--shell sh|powershell]", "Export a short-lived nooopsd token"),
      cmdRow("nooops env --allow-device-token", "Allow full device token export outside nooopsd")
    ],
    agents: [
      theme.bold(theme.bright("Agents & Secrets")),
      cmdRow("nooops init [--hook-only]", "Scan for secret patterns & install Git hook"),
      cmdRow("nooops setup [--agent claude-code|cursor|codex|opencode|all] [--dry-run]", "Install NoOops Skill & MCP for AI coding agents"),
      cmdRow("nooops mcp", "Run MCP stdio server")
    ],
    ssh: [
      theme.bold(theme.bright("SSH Access")),
      cmdRow("nooops ssh knock [host] [--user NAME] [--url URL]", "Request phone-approved SSH access to a host"),
      cmdRow("nooops ssh host [--strict] [--yes] [--url URL]", "Register THIS machine as an SSH host (Linux/Windows)"),
      cmdRow("nooops ssh status [--no-probe]", "Show local SSH key and managed hosts"),
      cmdRow("nooops ssh discover", "Scan ~/.ssh/config & known_hosts for existing servers")
    ],
    maintenance: [
      theme.bold(theme.bright("Updates & Recovery")),
      cmdRow("nooops update [--check]", "Verify and install a 2-of-3 signed CLI update"),
      cmdRow("nooops recover <backup-file>", "Decrypt an offline backup (.nps) and print")
    ],
    env: [
      theme.bold(theme.bright("Environment Variables")),
      envRow("NOOOPS_DEVICE_TOKEN", "In-memory token fallback (less secure than keyring/daemon)"),
      envRow("NOOOPS_URL", "Trusted server origin override when using NOOOPS_DEVICE_TOKEN"),
      envRow("NOOOPS_SCOPE", "Active scope override (owner/repo[/env])"),
      envRow("NOOOPS_KEYCHAIN_ONLY", "Set to 1 to forbid encrypted-file fallback"),
      envRow("NOOOPS_SOCKET_PATH", "Override nooopsd Unix socket path"),
      envRow("NOOOPS_DISABLE_DAEMON", "Set to 1 to bypass the Linux nooopsd service"),
      envRow("NOOOPS_UPDATE_ENABLED", "Set to 0 to turn off the signed update check"),
      envRow("NOOOPS_NO_UPDATE", "Set to 1 to skip startup update checks"),
      envRow("NO_COLOR", "Set to 1 to disable colored terminal output")
    ]
  };
  const selected = topic === "all" ? ["device", "agents", "api", "ssh", "openface", "maintenance", "env"] : [topic];
  if (!selected.every((key) => Object.hasOwn(sections, key))) return formatHelpText(stream, "overview");
  return ["", header, ...selected.map((key) => sections[key].join("\n"))].join("\n\n");
}
function printHelp(topic = "overview") {
  console.log(formatHelpText(process.stdout, topic));
}
async function cmdUpdate(args) {
  const theme = createCliTheme(process.stdout);
  const checkOnly = args.includes("--check");
  const force = args.includes("--force");
  const allowHttpLoopback = args.includes("--allow-http-loopback");
  let releaseOrigin;
  let basePath;
  let trustPath = path8.join(SESSION_DIR, "trusted-root.json");
  const allowTestFlags = Boolean(process.env.VITEST && process.env.NOOOPS_ALLOW_TEST_UPDATER_FLAGS === "1");
  for (let i = 0; i < args.length; i++) {
    if ((args[i] === "--origin" || args[i] === "--trust" || args[i] === "--base-path") && args[i + 1]) {
      if (!allowTestFlags) {
        throw new Error(`Flag "${args[i]}" is disabled in production builds.`);
      }
      if (args[i] === "--origin") releaseOrigin = args[++i];
      else if (args[i] === "--base-path") basePath = args[++i];
      else if (args[i] === "--trust") trustPath = args[++i];
    }
  }
  if (checkOnly) {
    const res = await checkForUpdate({
      releaseOrigin,
      basePath,
      allowHttpLoopback,
      trustPath,
      initialRoot: EMBEDDED_ROOT
    });
    if (res.status === "update_available") {
      console.log(
        `${theme.warn} ${theme.amber("Update available:")} ${theme.muted(res.currentVersion)} -> ${theme.green(res.latestVersion)}  ${theme.muted("(run `nooops update`)")}`
      );
    } else if (res.status === "up_to_date") {
      console.log(`${theme.ok} ${theme.bright("Up to date")} ${theme.muted(`(${res.currentVersion})`)}`);
    } else {
      console.log(`${theme.muted(`\u2022 Update check skipped: ${res.reason}`)}`);
    }
    return;
  }
  const targetPath = process.argv[1] ? fs8.realpathSync(process.argv[1]) : path8.resolve("cli.mjs");
  const applied = await applyUpdate({
    releaseOrigin,
    basePath,
    allowHttpLoopback,
    trustPath,
    initialRoot: EMBEDDED_ROOT,
    targetPath,
    force
  });
  if (applied.status === "updated") {
    console.log(
      `${theme.ok} Updated CLI ${theme.muted(applied.previousVersion)} -> ${theme.green(applied.newVersion)} ${theme.muted(`(${applied.targetPath})`)}`
    );
  } else {
    console.log(`${theme.ok} ${theme.bright("CLI is already up to date")} ${theme.muted(`(${applied.version})`)}`);
  }
}
async function maybeAutoUpdateOnStartup(cmd, fullArgs, opts) {
  try {
    const env = opts?.env ?? process.env;
    const trustPath = opts?.trustPath ?? path8.join(SESSION_DIR, "trusted-root.json");
    const stampPath = opts?.stampPath ?? path8.join(SESSION_DIR, "update-check.json");
    const targetPath = opts?.targetPath !== void 0 ? opts.targetPath : process.argv[1] ? fs8.realpathSync(process.argv[1]) : null;
    const nowMs = Date.now();
    if (!targetPath || !shouldAutoUpdate({ cmd, env, targetPath, stampPath, nowMs })) return;
    writeAutoUpdateStamp(stampPath, nowMs);
    const common = {
      trustPath,
      initialRoot: EMBEDDED_ROOT,
      releaseOrigin: opts?.releaseOrigin,
      basePath: opts?.basePath,
      allowHttpLoopback: opts?.allowHttpLoopback ?? false,
      fetchImpl: opts?.fetchImpl
    };
    const check = await checkForUpdate({ ...common, timeoutMs: 1500, failOpenOffline: true, stderr: () => {
    } });
    if (check.status !== "update_available") return;
    const applied = await applyUpdate({ ...common, targetPath });
    if (applied.status === "updated") {
      const reexec = reexecUpdatedCli(targetPath, fullArgs);
      process.exit(reexec.status);
    }
  } catch (err) {
    process.stderr.write(`[nooops] Update check skipped: ${err instanceof Error ? err.message : String(err)}
`);
  }
}
async function cmdInteractiveMenu(opts) {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const writeErr = opts?.stderrWrite ?? ((text) => process.stderr.write(text));
  const isTTY = opts?.isTTY ?? Boolean(process.stderr.isTTY);
  const theme = createCliTheme({ isTTY }, env);
  const promptLine = opts?.promptLine ?? (async (question) => {
    const rl = readline2.createInterface({ input: process.stdin, output: process.stderr });
    try {
      return await rl.question(question);
    } finally {
      rl.close();
    }
  });
  const existing = opts?.inspectPairing ? await opts.inspectPairing() : await inspectExistingPairing({ env });
  const isPaired = existing.paired && Boolean(existing.session);
  const autoResolved = isPaired ? resolveAutoScope(existing.session.activeScope, existing.session.scopes ?? [], env) : { scope: null, source: "none" };
  const activeScope = autoResolved.scope;
  const hasScope = Boolean(activeScope);
  const scopeHint = autoResolved.source === "git" ? `${activeScope} \xB7 auto-detected from git` : activeScope || "no active project yet";
  const statusLine = isPaired ? `${theme.ok} ${theme.green("Connected")} ${theme.muted(`(${scopeHint})`)}` : `${theme.amber("\u25CF")} ${theme.bright("Not connected")} ${theme.muted("\xB7 pair this device to get started")}`;
  const header = renderMascotSideBySide(
    [
      `${theme.bold(theme.bright("NoOops"))} ${theme.green("CLI")} ${theme.muted(`\xB7 v${CLI_VERSION}`)}`,
      statusLine,
      theme.muted("API key vault & outbound credential proxy"),
      theme.soft("https://nooops.dev")
    ],
    theme,
    opts?.columns ?? process.stderr.columns ?? 100
  );
  writeErr(`
${header}

`);
  const connect = {
    label: "Connect this device",
    badge: isPaired ? "[done]" : "[next]",
    badgeTone: isPaired ? "muted" : "green",
    muted: isPaired,
    command: "nooops connect",
    description: "Pair with your Vault via phone approval",
    action: "connect"
  };
  const project = {
    label: "Choose a project",
    badge: isPaired && !hasScope ? "[next]" : hasScope ? "[done]" : void 0,
    badgeTone: isPaired && !hasScope ? "green" : "muted",
    muted: hasScope,
    command: "nooops use",
    description: "Choose which repo's keys to use",
    action: "project"
  };
  const check = {
    label: "Check status",
    badge: isPaired && hasScope ? "[default]" : void 0,
    badgeTone: "green",
    command: "nooops status",
    description: "View device pairing, scope & SSH hosts",
    action: "status"
  };
  const next = !isPaired ? connect : !hasScope ? project : check;
  const hostSupported = platform === "linux" || platform === "win32";
  const ssh = [
    {
      label: "Request SSH access",
      command: "nooops ssh knock",
      description: "Knock on a registered SSH host",
      action: "knock"
    }
  ];
  if (hostSupported) {
    ssh.push({
      label: "Register this computer as a host",
      command: "nooops ssh host",
      description: "Configure sshd on this machine",
      action: "host"
    });
  }
  const groups = [
    {
      title: "Device and project",
      summary: "Connect, switch project, check status",
      items: [connect, project, check]
    },
    {
      title: "Agents and secrets",
      summary: "AI coding agents, secret scan & Git hook",
      items: [
        {
          label: "Set up AI agents",
          command: "nooops setup",
          description: "Wire Claude Code, Cursor, Codex, or OpenCode",
          action: "setup"
        },
        {
          label: "Scan a repo and add the Git hook",
          command: "nooops init",
          description: "Find leaked keys & install pre-commit hook",
          action: "init"
        }
      ]
    },
    {
      title: "SSH access",
      summary: hostSupported ? "Request SSH access, register host" : "Request SSH access",
      items: ssh
    },
    {
      title: "OpenFace witness",
      summary: "Pair a signing key, signing commands",
      items: [
        {
          label: "Pair a signing key",
          command: "nooops connect --openface-key",
          description: "Pair one Vault Ed25519 witness key",
          action: "pair"
        },
        {
          label: "Show signing commands",
          command: "nooops help openface",
          description: "View OpenFace witness usage & stdin format",
          action: "signHelp"
        }
      ]
    },
    {
      title: "Maintenance and help",
      summary: "Check for updates, full CLI reference",
      items: [
        {
          label: "Check for updates",
          command: "nooops update --check",
          description: "Verify signed TUF release",
          action: "update"
        },
        {
          label: "Show all commands",
          command: "nooops --help",
          description: "Print full CLI reference",
          action: "help"
        }
      ]
    }
  ];
  const mainItems = [
    {
      label: next.label,
      badge: !isPaired || !hasScope ? "[next]" : "[default]",
      badgeTone: "green",
      command: next.command,
      description: next.description
    },
    ...groups.map((group, idx) => ({
      label: group.title,
      submenu: true,
      description: group.summary,
      gapBefore: idx === 0
    })),
    { label: "Quit", muted: true, gapBefore: true }
  ];
  const surface = createMenuSurface();
  let selected = 0;
  let choice = null;
  try {
    while (true) {
      const picked = await selectOption(
        "Recommended & Tasks",
        mainItems,
        { ...opts, surface, clearOnFinish: false, hint: "\u2191\u2193 Move \xB7 Enter/\u2192 Open \xB7 Esc Quit" },
        selected
      );
      if (typeof picked !== "number" || picked === mainItems.length - 1) return;
      if (picked === 0) {
        choice = next.action;
        break;
      }
      selected = picked;
      const group = groups[picked - 1];
      const actions = [
        ...group.items,
        { label: "\u2190 Back", muted: true, gapBefore: true }
      ];
      const action = await selectOption(
        `NoOops \u203A ${group.title}`,
        actions,
        {
          ...opts,
          surface,
          clearOnFinish: false,
          allowLeftBack: true,
          hint: "\u2191\u2193 Move \xB7 Enter Select \xB7 \u2190/Esc Back"
        }
      );
      if (action === "quit") return;
      if (action === "back" || action === group.items.length) continue;
      choice = group.items[action].action;
      break;
    }
  } finally {
    clearMenuSurface(surface, writeErr, isTTY);
  }
  if (!choice) return;
  const run = opts?.dispatch ?? (async (subCmd, subArgs) => {
    switch (subCmd) {
      case "connect":
        await cmdConnect(subArgs);
        break;
      case "ssh":
        await cmdSsh(subArgs);
        break;
      case "status":
        await cmdStatus();
        break;
      case "use":
        cmdUse(subArgs);
        break;
      case "setup":
        cmdSetup(subArgs);
        break;
      case "init":
        cmdInit(subArgs);
        break;
      case "update":
        await cmdUpdate(subArgs);
        break;
      case "help":
        printHelp(subArgs[0] ?? "all");
        break;
    }
  });
  switch (choice) {
    case "pair": {
      const id = (await promptLine("  Signing Key ID from the Vault (Enter to cancel) ")).trim();
      if (id) await run("connect", ["--openface-key", id]);
      break;
    }
    case "signHelp":
      await run("help", ["openface"]);
      break;
    case "connect":
      await run("connect", []);
      break;
    case "project": {
      const scopes = (existing.session?.scopes ?? []).filter((scope) => scope.includes("/"));
      if (scopes.length) {
        const scopeItems = [
          ...scopes.map((scope) => ({
            label: scope,
            badge: scope === activeScope ? "[active]" : void 0,
            badgeTone: "green"
          })),
          { label: "Enter another project\u2026", muted: true, gapBefore: true }
        ];
        const picked = await selectOption(
          "Choose a project",
          scopeItems,
          { ...opts, hint: "\u2191\u2193 Move \xB7 Enter Select \xB7 Esc Cancel" }
        );
        if (typeof picked !== "number") return;
        if (picked < scopes.length) {
          await run("use", [scopes[picked]]);
          break;
        }
      }
      const entered = (await promptLine("  Project (owner/repo) ")).trim();
      if (entered) await run("use", [entered]);
      break;
    }
    case "setup":
      await run("setup", []);
      break;
    case "init":
      await run("init", []);
      break;
    case "status":
      await run("status", []);
      await run("ssh", ["status", "--no-probe"]);
      break;
    case "knock": {
      const host = (await promptLine(`  Host alias (optional, Enter to choose on phone): `)).trim();
      await run("ssh", host ? ["knock", host] : ["knock"]);
      break;
    }
    case "host":
      await run("ssh", ["host"]);
      break;
    case "update":
      await run("update", ["--check"]);
      break;
    case "help":
      await run("help", []);
      break;
  }
}
var signingKeyPattern = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
async function signOpenFace(args) {
  const [preset, keyId] = args;
  if (args.length !== 2 || preset !== "openface" || !keyId || !signingKeyPattern.test(keyId)) {
    throw new Error("Usage: nooops sign openface KEY_ID < request.json");
  }
  let input = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 8192) throw new Error("OpenFace request too large.");
  }
  const request = JSON.parse(input);
  const digest = request?.canonical_digest_hex;
  if (request?.version !== 1 || request.purpose !== "openface-witness-attestation" || typeof request.witness_id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(request.witness_id) || typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest)) {
    throw new Error("Invalid OpenFace signing request.");
  }
  const meta = await loadSessionMetadata();
  let result;
  if (meta.tokenStorage === "systemd-daemon") {
    const socket = resolveDaemonSocketPath(process.env);
    if (!socket) throw new Error("No daemon socket configured.");
    const response = await daemonRequest(socket, "sign_openface", { keyId, digest });
    if (response.status !== 200) throw new Error(`OpenFace signing failed (HTTP ${response.status}).`);
    result = JSON.parse(response.body);
  } else {
    const session = await loadSession();
    const response = await fetchNoRedirects(`${session.url}/api/sign/${keyId}`, {
      method: "POST",
      headers: { authorization: `Bearer ${session.deviceToken}`, "content-type": "application/json" },
      body: JSON.stringify({ digest_hex: digest }),
      signal: AbortSignal.timeout(65e3)
    }, { redactToken: session.deviceToken, rejectRedirects: true });
    if (!response.ok) throw new Error(`OpenFace signing failed (HTTP ${response.status}).`);
    result = await response.json();
  }
  console.log(JSON.stringify(verifyWitnessResponse(result, keyId, request.witness_id, digest)));
}
async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(CLI_VERSION);
    return;
  }
  if (cmd === "--help" || cmd === "-h" || cmd === "help" || args.includes("--help") || args.includes("-h")) {
    const topics = {
      connect: "device",
      status: "device",
      use: "device",
      disconnect: "device",
      migrate: "device",
      local: "api",
      call: "api",
      env: "api",
      ssh: "ssh",
      sign: "openface",
      setup: "agents",
      mcp: "agents",
      init: "agents",
      update: "maintenance",
      recover: "maintenance"
    };
    const topic = cmd === "help" || cmd === "--help" || cmd === "-h" ? args[0] : cmd && Object.hasOwn(topics, cmd) ? topics[cmd] : void 0;
    printHelp(topic);
    return;
  }
  if (cmd === "local") {
    const [action, scope, service, ...rest] = args;
    if (!scope || !service || !["env", "call"].includes(action)) {
      throw new Error("Usage: nooops local <env|call> owner/repo[/env] service [METHOD path --data JSON]");
    }
    if (action === "call") return cmdCall([service, ...rest], scope);
    const socket = resolveDaemonSocketPath(process.env);
    if (!socket) throw new Error("Local daemon disabled.");
    const minted = await daemonRequest(socket, "direct_env", { scope, service });
    const exports = buildEnvExports(minted.localBaseUrl, scope, minted.localToken, "sh");
    console.log(exports.split("\n").filter((line) => line.startsWith("export " + service.toUpperCase() + "_")).join("\n"));
    return;
  }
  if (cmd === "sign") return signOpenFace(args);
  await maybeAutoUpdateOnStartup(cmd, process.argv.slice(2));
  switch (cmd) {
    case "connect":
      await cmdConnect(args);
      break;
    case "migrate":
      await cmdMigrate(args);
      break;
    case "use":
      cmdUse(args);
      break;
    case "status":
      await cmdStatus();
      break;
    case "env":
      await cmdEnv(args);
      break;
    case "init":
      cmdInit(args);
      break;
    case "call":
      await cmdCall(args);
      break;
    case "setup":
      cmdSetup(args);
      break;
    case "mcp":
      await cmdMcp();
      break;
    case "disconnect":
      await cmdDisconnect(args);
      break;
    case "ssh":
      await cmdSsh(args);
      break;
    case "update":
      await cmdUpdate(args);
      break;
    case "recover":
      await cmdRecover(args);
      break;
    default:
      if (!cmd && process.stdin.isTTY && process.stdout.isTTY) {
        await cmdInteractiveMenu();
      } else {
        printHelp();
      }
      break;
  }
}
var isMain = process.argv[1]?.endsWith("index.js") || process.argv[1]?.endsWith("index.ts") || process.argv[1]?.endsWith("cli.mjs") || process.argv[1]?.endsWith("nooops");
if (isMain) {
  main().catch((err) => {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const safeMsg = redactSecret(redactSecret(rawMsg, lastLoadedDeviceToken), loadTokenFromEnv());
    const theme = createCliTheme(process.stderr);
    const lines = wrapMessage(safeMsg, process.stderr, { prefixWidth: 9 });
    console.error(`${theme.err} ${theme.red("Error:")} ${lines[0]}`);
    for (const line of lines.slice(1)) console.error(line);
    process.exit(1);
  });
}
export {
  NOOOPS_SKILL_MD,
  buildCallUrl,
  buildEnvExports,
  cmdConnect,
  cmdDisconnect,
  cmdEnv,
  cmdInteractiveMenu,
  confirmRePairIfAlreadyConnected,
  decryptBackupOffline,
  detectGitScope,
  fetchNoRedirects,
  formatHelpText,
  formatProxyErrorMessage,
  inspectExistingPairing,
  loadSession,
  loadSessionMetadata,
  maybeAutoUpdateOnStartup,
  migrateSessionStorage,
  parseGitHubRemoteUrl,
  readBackupFileBounded,
  resolveAutoScope,
  saveNewPairing,
  tokenStorageLabel,
  updateSessionPreferences,
  upsertCodexConfigToml,
  validateScope
};
