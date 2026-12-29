/**
 * Keeps the release label (timestamp.json) fresh.
 *
 * The label says "this is the newest version" and is only valid for about a week, so nobody can
 * pass off an old version as current. Without renewal, installs and updates stop a week after
 * each release. Here the server signs a new label for the release it already serves.
 *
 * This can never release software. It only renews a label that the release itself signed, for
 * exactly the same targets.json, and targets.json needs two other keys that are not on the server.
 * If anything looks wrong it does nothing, and the label from the release is served unchanged.
 */
import { fromBase64, sha256Hex } from "./crypto.js";
import { PINNED_TUF_ROOT, type TufRootMetadata } from "./install-scripts.js";

interface Envelope<T> { signed: T; signatures: Array<{ keyid: string; sig: string }> }
interface Label { type: "timestamp"; version: number; expires: string; targetsVersion: number; targetsSha256: string }
interface Targets { type: "targets"; version: number; expires: string }

const DAY_MS = 86_400_000;
/** Label versions count days from here. cli/scripts/sign-release.mjs uses the same start. */
const FIRST_DAY_MS = Date.UTC(2026, 8, 1);
const VALID_DAYS = 8;

const bytes = (text: string) => new TextEncoder().encode(text);
const pemBody = (pem: string) => fromBase64(pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, ""));

/** Same rules as canonicalJson in cli/src/tuf.ts: sorted keys, no spaces. */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  const entries = Object.entries(value).filter(([, item]) => item !== undefined).sort(([a], [b]) => (a < b ? -1 : 1));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(",")}}`;
}

async function signedByLabelKey(envelope: Envelope<unknown>, root: TufRootMetadata): Promise<boolean> {
  const role = root.signed.roles.timestamp;
  const payload = bytes(canonicalJson(envelope.signed));
  const valid = new Set<string>();
  const seenSpki = new Set<string>();
  for (const { keyid, sig } of envelope.signatures) {
    const pem = root.signed.keys[keyid];
    if (!role.keyids.includes(keyid) || !pem) continue;
    const spkiKey = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
    if (seenSpki.has(spkiKey)) continue;
    const key = await crypto.subtle.importKey("spki", pemBody(pem), "Ed25519", false, ["verify"]);
    if (await crypto.subtle.verify("Ed25519", key, fromBase64(sig), payload)) {
      valid.add(keyid);
      seenSpki.add(spkiKey);
    }
  }
  return valid.size >= role.threshold;
}

/** Returns a fresh label for the same release. Throws when the release files do not belong together. */
export async function renewLabel(opts: {
  label: Envelope<Label>;
  targets: Envelope<Targets>;
  /** The key file made by sign-release.mjs --keygen, as JSON. */
  keyJson: string;
  root?: TufRootMetadata;
  now?: number;
}): Promise<Envelope<Label>> {
  const { label, targets, root = PINNED_TUF_ROOT, now = Date.now() } = opts;
  if (label.signed.type !== "timestamp" || !Number.isInteger(label.signed.version)) throw new Error("Not a release label.");
  if (!(await signedByLabelKey(label, root))) throw new Error("The release label has no valid signature.");
  if (targets.signed.version !== label.signed.targetsVersion || (await sha256Hex(canonicalJson(targets))) !== label.signed.targetsSha256) {
    throw new Error("targets.json does not belong to this release label.");
  }
  if (!(Date.parse(targets.signed.expires) > now)) throw new Error("targets.json has expired. A new release is needed.");

  // The same bytes all day on every server, and a version that never goes down, also after a release.
  const day = Math.floor((now - FIRST_DAY_MS) / DAY_MS);
  const signed: Label = {
    ...label.signed,
    version: Math.max(label.signed.version, day),
    expires: new Date(FIRST_DAY_MS + (day + VALID_DAYS) * DAY_MS).toISOString(),
  };
  const { keyid, privateKeyPem } = JSON.parse(opts.keyJson) as { keyid: string; privateKeyPem: string };
  const key = await crypto.subtle.importKey("pkcs8", pemBody(privateKeyPem), "Ed25519", false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", key, bytes(canonicalJson(signed))));
  const renewed = { signed, signatures: [{ keyid, sig: btoa(String.fromCharCode(...sig)) }] };
  if (!(await signedByLabelKey(renewed, root))) throw new Error("The signing key does not match the release root.");
  return renewed;
}

/** The fresh label as a response, or null to serve the file from the release. */
export async function freshLabelResponse(assets: Fetcher, url: string, keyJson: string | undefined): Promise<Response | null> {
  if (!keyJson) return null;
  try {
    const [label, targets] = await Promise.all(
      ["/timestamp.json", "/targets.json"].map(async (path) => {
        const file = await assets.fetch(new Request(new URL(path, url)));
        if (!file.ok) throw new Error(`${path} is missing.`);
        return file.json();
      }),
    );
    const renewed = await renewLabel({ label: label as Envelope<Label>, targets: targets as Envelope<Targets>, keyJson });
    return new Response(`${JSON.stringify(renewed, null, 2)}\n`, {
      headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=0, must-revalidate" },
    });
  } catch (err) {
    // Never log the key: JSON.parse errors can quote their input.
    console.error("Release label was not renewed:", err instanceof SyntaxError ? "unreadable JSON" : err instanceof Error ? err.message : "unknown error");
    return null;
  }
}
