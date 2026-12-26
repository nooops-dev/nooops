import * as crypto from "node:crypto";
import * as fs from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import app from "./index.js";
import { PINNED_TUF_ROOT, type TufRootMetadata } from "./install-scripts.js";
import { renewLabel } from "./release-label.js";
import { generateEd25519Keypair, hashMetadataEnvelope, signMetadata, verifyReleaseBundle } from "../../cli/src/tuf.js";

const DAY = 86_400_000;
const START = Date.UTC(2026, 8, 1);
const NOW = Date.UTC(2027, 0, 20, 9);
const publicFile = (name: string) => JSON.parse(fs.readFileSync(new URL(`../../ui/public/${name}`, import.meta.url), "utf8"));

function release(opts: { labelVersion?: number; targetsExpires?: number } = {}) {
  const [rootKey, targetsKey, labelKey] = [generateEd25519Keypair(), generateEd25519Keypair(), generateEd25519Keypair()];
  const role = (key: { keyid: string }) => ({ keyids: [key.keyid], threshold: 1 });
  const root = signMetadata(
    {
      type: "root" as const,
      version: 1,
      expires: new Date(NOW + 300 * DAY).toISOString(),
      keys: Object.fromEntries([rootKey, targetsKey, labelKey].map((key) => [key.keyid, key.publicKeyPem])),
      roles: { root: role(rootKey), targets: role(targetsKey), timestamp: role(labelKey) },
    },
    [rootKey],
  );
  const binary = Buffer.from("cli");
  const targets = signMetadata(
    {
      type: "targets" as const,
      version: 15,
      expires: new Date(opts.targetsExpires ?? NOW + 60 * DAY).toISOString(),
      targets: { "cli.mjs": { version: "0.1.14", size: 3, path: "cli.mjs", sha256: crypto.createHash("sha256").update(binary).digest("hex") } },
    },
    [targetsKey],
  );
  const label = signMetadata(
    { type: "timestamp" as const, version: opts.labelVersion ?? 15, expires: new Date(NOW - 20 * DAY).toISOString(), targetsVersion: 15, targetsSha256: hashMetadataEnvelope(targets) },
    [labelKey],
  );
  const accepts = (timestamp: typeof label, now: number, min = 0) =>
    verifyReleaseBundle({ trustedRoot: root, timestamp, targets, targetName: "cli.mjs", binaryBytes: binary, currentVersion: "0.1.13", now: new Date(now), minTimestampVersion: min });
  return { root: root as TufRootMetadata, targets, label, labelKey, targetsKey, keyJson: JSON.stringify(labelKey), accepts };
}

describe("release label renewal", () => {
  it("makes an expired label valid again for the same release", async () => {
    const r = release();
    expect(() => r.accepts(r.label, NOW)).toThrow(/expired/);
    const renewed = await renewLabel({ ...r, now: NOW });
    expect(r.accepts(renewed, NOW).targetInfo.version).toBe("0.1.14");
    expect(renewed.signed.targetsSha256).toBe(r.label.signed.targetsSha256);
    expect(r.accepts(renewed, NOW + 7 * DAY)).toBeTruthy();
    expect(() => r.accepts(renewed, NOW + 8 * DAY)).toThrow(/expired/);
  });

  it("is the same all day and never goes down, also right after a release", async () => {
    const r = release();
    const morning = await renewLabel({ ...r, now: NOW });
    expect(await renewLabel({ ...r, now: NOW + 10 * 3_600_000 })).toEqual(morning);
    const next = await renewLabel({ ...r, now: NOW + DAY });
    expect(next.signed.version).toBe(morning.signed.version + 1);
    expect(r.accepts(next, NOW + DAY, morning.signed.version)).toBeTruthy();
    const day = Math.floor((NOW - START) / DAY);
    const later = release({ labelVersion: day + 1 });
    const versions = await Promise.all([0, 1, 2].map(async (n) => (await renewLabel({ ...later, now: NOW + n * DAY })).signed.version));
    expect(versions).toEqual([day + 1, day + 1, day + 2]);
  });

  it("refuses files that do not belong together, other keys and old releases", async () => {
    const r = release();
    const other = release();
    await expect(renewLabel({ ...r, targets: other.targets, now: NOW })).rejects.toThrow(/does not belong/);
    const forged = { ...r.label, signed: { ...r.label.signed, targetsSha256: hashMetadataEnvelope(other.targets) } };
    await expect(renewLabel({ ...r, label: forged, targets: other.targets, now: NOW })).rejects.toThrow(/no valid signature/);
    await expect(renewLabel({ ...r, keyJson: other.keyJson, now: NOW })).rejects.toThrow(/does not match/);
    await expect(renewLabel({ ...r, keyJson: JSON.stringify({ ...r.targetsKey, keyid: r.labelKey.keyid }), now: NOW })).rejects.toThrow(/does not match/);
    const old = release({ targetsExpires: NOW - DAY });
    await expect(renewLabel({ ...old, now: NOW })).rejects.toThrow(/new release/);
  });
});

describe("GET /timestamp.json", () => {
  afterEach(() => { vi.restoreAllMocks(); });
  const get = (env: Record<string, unknown>) => {
    const ASSETS = { fetch: async (req: Request) => Response.json(publicFile(new URL(req.url).pathname.slice(1))) };
    return app.request("https://app.nooops.dev/timestamp.json", {}, { APP_ORIGIN: "https://app.nooops.dev", ASSETS, ...env });
  };

  it("serves the file from the release without a key, or when the key is wrong, and never prints the key", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const wrong = JSON.stringify({ ...generateEd25519Keypair(), keyid: PINNED_TUF_ROOT.signed.roles.timestamp.keyids[0] });
    for (const TUF_TIMESTAMP_KEY of [undefined, "", "SECRET-not-json", wrong]) {
      const res = await get({ TUF_TIMESTAMP_KEY });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual(publicFile("timestamp.json"));
    }
    expect(log).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(log.mock.calls)).not.toMatch(/SECRET|PRIVATE/);
  });
});
