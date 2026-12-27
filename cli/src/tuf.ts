import * as crypto from "node:crypto";

export interface RoleKeys {
  keyids: string[];
  threshold: number;
}

export interface RootMetadata {
  type: "root";
  version: number;
  expires: string;
  keys: Record<string, string>;
  roles: {
    root: RoleKeys;
    targets: RoleKeys;
    timestamp: RoleKeys;
  };
}

export interface TargetInfo {
  version: string;
  sha256: string;
  size: number;
  path: string;
}

export interface TargetsMetadata {
  type: "targets";
  version: number;
  expires: string;
  targets: Record<string, TargetInfo>;
}

export interface TimestampMetadata {
  type: "timestamp";
  version: number;
  expires: string;
  targetsVersion: number;
  targetsSha256: string;
}

export interface MetadataSignature {
  keyid: string;
  sig: string;
}

export interface SignedEnvelope<T> {
  signed: T;
  signatures: MetadataSignature[];
}

export interface SignerKey {
  keyid: string;
  privateKeyPem: string;
}

export interface Ed25519Keypair {
  keyid: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface VerifyReleaseBundleOptions {
  trustedRoot: SignedEnvelope<RootMetadata>;
  rootChain?: Array<SignedEnvelope<RootMetadata>>;
  timestamp: SignedEnvelope<TimestampMetadata>;
  targets: SignedEnvelope<TargetsMetadata>;
  targetName: string;
  binaryBytes: Uint8Array;
  currentVersion: string;
  now?: Date;
  minTimestampVersion?: number;
  minTargetsVersion?: number;
}

export interface VerifiedReleaseBundle {
  verifiedRoot: SignedEnvelope<RootMetadata>;
  targetInfo: TargetInfo;
}

/**
 * Deterministic canonical JSON serialization with recursively sorted object keys.
 */
export function canonicalJson(value: unknown): string {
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
    const items = value.map((item) => (item === undefined ? "null" : canonicalJson(item)));
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const val = obj[key];
      if (val === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(val)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonicalJson: ${typeof value}`);
}

export function sha256Hex(data: Uint8Array | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function computeKeyId(publicKeyPem: string): string {
  return sha256Hex(Buffer.from(publicKeyPem, "utf8")).slice(0, 16);
}

/**
 * Generate an Ed25519 keypair whose keyid is the first 16 hex chars of SHA-256(SPKI PEM).
 */
export function generateEd25519Keypair(): Ed25519Keypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    keyid: computeKeyId(publicKey),
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
  };
}

/**
 * Sign a metadata payload using one or more Ed25519 private keys over canonical JSON.
 */
export function signMetadata<T>(signed: T, signers: SignerKey[]): SignedEnvelope<T> {
  const canonicalPayload = Buffer.from(canonicalJson(signed), "utf8");
  const signatures: MetadataSignature[] = signers.map((signer) => ({
    keyid: signer.keyid,
    sig: crypto.sign(null, canonicalPayload, signer.privateKeyPem).toString("base64"),
  }));
  return { signed, signatures };
}

export function hashMetadataEnvelope(envelope: SignedEnvelope<unknown>): string {
  return sha256Hex(Buffer.from(canonicalJson(envelope), "utf8"));
}

function assertNotExpired(expires: string, now: Date, label: string): void {
  const expiresMs = Date.parse(expires);
  if (!Number.isFinite(expiresMs)) {
    throw new Error(`Invalid expiration timestamp for ${label}: "${expires}".`);
  }
  if (expiresMs <= now.getTime()) {
    throw new Error(`TUF ${label} metadata expired at ${expires}.`);
  }
}

/**
 * Verify that an envelope meets the threshold of unique valid Ed25519 signatures from allowed keyids.
 */
export function verifyThresholdSignatures<T>(
  envelope: SignedEnvelope<T>,
  keys: Record<string, string>,
  role: RoleKeys,
  roleName = "role",
): string[] {
  if (!envelope || typeof envelope !== "object" || envelope.signed === undefined || !Array.isArray(envelope.signatures)) {
    throw new Error(`Malformed signed envelope for ${roleName}.`);
  }
  if (!role || !Number.isInteger(role.threshold) || role.threshold < 1 || !Array.isArray(role.keyids)) {
    throw new Error(`Invalid role policy for ${roleName}.`);
  }
  const canonicalPayload = Buffer.from(canonicalJson(envelope.signed), "utf8");
  const allowedKeyIds = new Set(role.keyids);
  const validKeyIds = new Set<string>();
  const validSpkiDer = new Set<string>();

  for (const entry of envelope.signatures) {
    if (!entry || typeof entry.keyid !== "string" || typeof entry.sig !== "string") continue;
    if (!allowedKeyIds.has(entry.keyid)) continue;
    if (validKeyIds.has(entry.keyid)) continue;
    const publicKeyPem =
      keys && Object.prototype.hasOwnProperty.call(keys, entry.keyid) ? keys[entry.keyid] : undefined;
    if (typeof publicKeyPem !== "string" || !publicKeyPem.trim()) continue;
    if (computeKeyId(publicKeyPem) !== entry.keyid) continue;
    try {
      const pubKey = crypto.createPublicKey(publicKeyPem);
      if (pubKey.asymmetricKeyType !== "ed25519") continue;
      const spkiDer = pubKey.export({ type: "spki", format: "der" }).toString("base64");
      if (validSpkiDer.has(spkiDer)) continue;
      const sigBytes = Buffer.from(entry.sig, "base64");
      if (sigBytes.length === 0) continue;
      if (crypto.verify(null, canonicalPayload, pubKey, sigBytes)) {
        validKeyIds.add(entry.keyid);
        validSpkiDer.add(spkiDer);
      }
    } catch {
      // Invalid key or malformed signature encoding; ignore and continue counting valid ones.
    }
  }

  if (validKeyIds.size < role.threshold) {
    throw new Error(
      `Insufficient valid signatures for ${roleName}: got ${validKeyIds.size}, required ${role.threshold}.`,
    );
  }

  return [...validKeyIds];
}

function assertValidRootShape(root: SignedEnvelope<RootMetadata>, label: string): void {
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

/**
 * Verify a sequential root rotation chain starting from a pinned trustedRoot.
 * Enforces version = current.version + 1, non-expired metadata, and signatures
 * meeting BOTH current root threshold AND next root threshold at each step.
 */
export function verifyRootRotation(
  trustedRoot: SignedEnvelope<RootMetadata>,
  rootChain: Array<SignedEnvelope<RootMetadata>>,
  now: Date = new Date(),
): SignedEnvelope<RootMetadata> {
  assertValidRootShape(trustedRoot, "trusted root");
  verifyThresholdSignatures(
    trustedRoot,
    trustedRoot.signed.keys,
    trustedRoot.signed.roles.root,
    `trusted root v${trustedRoot.signed.version}`,
  );

  let current = trustedRoot;
  for (let i = 0; i < rootChain.length; i += 1) {
    const next = rootChain[i]!;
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
        `Root version rollback rejected: received v${next.signed.version}, current is v${current.signed.version}.`,
      );
    }
    if (next.signed.version !== current.signed.version + 1) {
      throw new Error(
        `Root version gap rejected: expected v${current.signed.version + 1}, got v${next.signed.version}.`,
      );
    }

    assertNotExpired(next.signed.expires, now, `root v${next.signed.version}`);
    verifyThresholdSignatures(
      next,
      current.signed.keys,
      current.signed.roles.root,
      `root v${next.signed.version} (previous root threshold)`,
    );
    verifyThresholdSignatures(
      next,
      next.signed.keys,
      next.signed.roles.root,
      `root v${next.signed.version} (new root threshold)`,
    );
    current = next;
  }

  assertNotExpired(current.signed.expires, now, `root v${current.signed.version}`);
  return current;
}

/**
 * Numeric major.minor.patch semver comparison (-1, 0, or 1).
 */
export function compareSemver(a: string, b: string): number {
  const parse = (raw: string): [number, number, number] => {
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

/**
 * Full TUF release bundle verification:
 * root rotation -> timestamp signature & expiry -> targets signature, expiry,
 * matching version & sha256 against timestamp -> anti-downgrade -> SHA-256 & byte length.
 */
const MAX_METADATA_VERSION_JUMP = 10_000;

export function verifyReleaseBundle(opts: VerifyReleaseBundleOptions): VerifiedReleaseBundle {
  const now = opts.now ?? new Date();
  const verifiedRoot = verifyRootRotation(opts.trustedRoot, opts.rootChain ?? [], now);

  if (!opts.timestamp?.signed || opts.timestamp.signed.type !== "timestamp") {
    throw new Error('Invalid timestamp metadata: expected type "timestamp".');
  }
  if (!Number.isInteger(opts.timestamp.signed.version) || opts.timestamp.signed.version < 1) {
    throw new Error(`Invalid timestamp version: ${String(opts.timestamp.signed.version)}.`);
  }
  if (
    opts.minTimestampVersion !== undefined &&
    opts.timestamp.signed.version < opts.minTimestampVersion
  ) {
    throw new Error(
      `Timestamp version rollback rejected: v${opts.timestamp.signed.version} < v${opts.minTimestampVersion}.`,
    );
  }
  if (opts.timestamp.signed.version - (opts.minTimestampVersion ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Timestamp version jump rejected: v${opts.timestamp.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${opts.minTimestampVersion ?? 0}.`,
    );
  }
  assertNotExpired(opts.timestamp.signed.expires, now, "timestamp");
  verifyThresholdSignatures(
    opts.timestamp,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.timestamp,
    "timestamp",
  );

  if (!opts.targets?.signed || opts.targets.signed.type !== "targets") {
    throw new Error('Invalid targets metadata: expected type "targets".');
  }
  if (!Number.isInteger(opts.targets.signed.version) || opts.targets.signed.version < 1) {
    throw new Error(`Invalid targets version: ${String(opts.targets.signed.version)}.`);
  }
  if (
    opts.minTargetsVersion !== undefined &&
    opts.targets.signed.version < opts.minTargetsVersion
  ) {
    throw new Error(
      `Targets version rollback rejected: v${opts.targets.signed.version} < v${opts.minTargetsVersion}.`,
    );
  }
  if (opts.targets.signed.version - (opts.minTargetsVersion ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Targets version jump rejected: v${opts.targets.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${opts.minTargetsVersion ?? 0}.`,
    );
  }
  assertNotExpired(opts.targets.signed.expires, now, "targets");
  verifyThresholdSignatures(
    opts.targets,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.targets,
    "targets",
  );

  if (opts.targets.signed.version !== opts.timestamp.signed.targetsVersion) {
    throw new Error(
      `Targets version mismatch: timestamp expects v${opts.timestamp.signed.targetsVersion}, got v${opts.targets.signed.version}.`,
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
      `Version downgrade rejected for "${opts.targetName}": candidate ${targetInfo.version} < current ${opts.currentVersion}.`,
    );
  }

  if (!Number.isInteger(targetInfo.size) || targetInfo.size < 0) {
    throw new Error(`Invalid target size for "${opts.targetName}": ${String(targetInfo.size)}.`);
  }
  if (opts.binaryBytes.byteLength !== targetInfo.size) {
    throw new Error(
      `Target byte size mismatch for "${opts.targetName}": expected ${targetInfo.size}, got ${opts.binaryBytes.byteLength}.`,
    );
  }

  const actualBinarySha256 = sha256Hex(opts.binaryBytes);
  if (actualBinarySha256 !== targetInfo.sha256.toLowerCase()) {
    throw new Error(
      `Target SHA-256 mismatch for "${opts.targetName}": expected ${targetInfo.sha256}, got ${actualBinarySha256}.`,
    );
  }

  return { verifiedRoot, targetInfo };
}
