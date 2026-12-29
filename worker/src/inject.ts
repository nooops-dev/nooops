import { isReadOnly, type ServiceDef } from "@nooops/shared";

export function presetRules(preset: "read" | "full" = "full") {
  return preset === "read" ? JSON.stringify([{ methods: ["GET", "HEAD"], path_prefix: "/" }]) : null;
}

export function permitsMethod(policy: string | null, method: string) {
  if (policy == null) return true;
  let parsed: unknown;
  try {
    parsed = JSON.parse(policy);
  } catch {
    return method === "GET" || method === "HEAD";
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    return method === "GET" || method === "HEAD";
  }
  return !isReadOnly(policy) || method === "GET" || method === "HEAD";
}

const ALWAYS_STRIP_EXACT = new Set([
  "authorization",
  "cookie",
  "proxy-authorization",
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
  "expect",
  "proxy-authenticate",
  "proxy-connection",
  "accept-encoding",
  "forwarded",
  "x-real-ip",
  "x-client-ip",
  "true-client-ip",
  "origin",
  "referer",
  "x-http-method-override",
  "x-http-method",
  "x-method-override",
]);

export function shouldStripHeader(nameLower: string, service?: Pick<ServiceDef, "auth_in" | "auth_header">): boolean {
  if (ALWAYS_STRIP_EXACT.has(nameLower)) return true;
  if (nameLower.startsWith("cf-") || nameLower.startsWith("x-forwarded-")) return true;
  if (nameLower.startsWith("x-nooops-")) return true;
  if (service?.auth_in === "header" && service.auth_header) {
    if (nameLower === service.auth_header.toLowerCase()) return true;
  }
  if (service?.auth_in === "google_sa" && nameLower === "authorization") {
    return true;
  }
  return false;
}

export const NOOOPS_TOKEN_VALUE_RE = /nooops_(dev|local|dcy)_/i;

function parseIpv4Octets(raw: string): [number, number, number, number] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] as [number, number, number, number];
  for (let i = 0; i < 4; i++) {
    const part = m[i + 1]!;
    if (part.length > 1 && part.startsWith("0")) return null;
    if (!Number.isInteger(octets[i]) || octets[i]! < 0 || octets[i]! > 255) return null;
  }
  return octets;
}

function isPrivateOrReservedIpv4Octets([a, b, c]: [number, number, number, number]): boolean {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Tailscale)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (private)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (private)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a >= 224) return true; // multicast (224/4) & reserved/broadcast (240/4)
  return false;
}

function parseIpv6Words(raw: string): number[] | null {
  let addr = raw;
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);
  if (!addr || addr.includes(":::")) return null;

  // Expand trailing dotted-quad IPv4 (e.g. ::ffff:127.0.0.1) into two 16-bit hex groups
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(addr.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblParts = addr.split("::");
  if (dblParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const groups = side.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  if (dblParts.length === 1) {
    const words = parseSide(dblParts[0]!);
    return words && words.length === 8 ? words : null;
  }

  const left = parseSide(dblParts[0]!);
  const right = parseSide(dblParts[1]!);
  if (!left || !right || left.length + right.length >= 8) return null;
  const zeros = new Array<number>(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

/**
 * Returns true when an IPv4 or IPv6 literal falls in loopback, private, link-local,
 * CGNAT, cloud metadata, unspecified, multicast, or IPv4-mapped equivalent ranges,
 * or if the string cannot be parsed as a valid IP address (fail closed).
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  let clean = ip.trim().toLowerCase();
  if (clean.startsWith("[") && clean.endsWith("]")) {
    clean = clean.slice(1, -1);
  }
  if (!clean) return true;

  const v4 = parseIpv4Octets(clean);
  if (v4) {
    return isPrivateOrReservedIpv4Octets(v4);
  }

  const v6 = parseIpv6Words(clean);
  if (!v6) return true;

  // ::/128 (unspecified) and ::1/128 (loopback)
  if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0) {
    if (v6[6] === 0 && (v6[7] === 0 || v6[7] === 1)) return true;
    // IPv4-compatible ::w6:w7
    const compat: [number, number, number, number] = [
      (v6[6]! >> 8) & 0xff,
      v6[6]! & 0xff,
      (v6[7]! >> 8) & 0xff,
      v6[7]! & 0xff,
    ];
    return isPrivateOrReservedIpv4Octets(compat);
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0xffff) {
    const mapped: [number, number, number, number] = [
      (v6[6]! >> 8) & 0xff,
      v6[6]! & 0xff,
      (v6[7]! >> 8) & 0xff,
      v6[7]! & 0xff,
    ];
    return isPrivateOrReservedIpv4Octets(mapped);
  }

  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (v6[0] === 0x0064 && v6[1] === 0xff9b && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0) {
    const nat64: [number, number, number, number] = [
      (v6[6]! >> 8) & 0xff,
      v6[6]! & 0xff,
      (v6[7]! >> 8) & 0xff,
      v6[7]! & 0xff,
    ];
    return isPrivateOrReservedIpv4Octets(nat64);
  }

  // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
  if (v6[0] === 0x0064 && v6[1] === 0xff9b && v6[2] === 1) {
    return true;
  }

  // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
  if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0xffff && v6[5] === 0) {
    const siit: [number, number, number, number] = [
      (v6[6]! >> 8) & 0xff,
      v6[6]! & 0xff,
      (v6[7]! >> 8) & 0xff,
      v6[7]! & 0xff,
    ];
    return isPrivateOrReservedIpv4Octets(siit);
  }

  // 2002::/16 (RFC 3056 6to4)
  if (v6[0] === 0x2002) {
    const sixToFour: [number, number, number, number] = [
      (v6[1]! >> 8) & 0xff,
      v6[1]! & 0xff,
      (v6[2]! >> 8) & 0xff,
      v6[2]! & 0xff,
    ];
    return isPrivateOrReservedIpv4Octets(sixToFour);
  }

  // 2001:0000::/32 (RFC 4380 Teredo)
  if (v6[0] === 0x2001 && v6[1] === 0x0000) {
    return true;
  }

  const w0 = v6[0]!;
  if ((w0 & 0xfe00) === 0xfc00) return true; // fc00::/7 (Unique Local, incl. AWS fd00:ec2::254)
  if ((w0 & 0xffc0) === 0xfe80) return true; // fe80::/10 (Link-Local)
  if ((w0 & 0xffc0) === 0xfec0) return true; // fec0::/10 (Deprecated Site-Local)
  if ((w0 & 0xff00) === 0xff00) return true; // ff00::/8 (Multicast)
  return false;
}

export type UpstreamHostValidator = (hostname: string) => Promise<void>;

let upstreamHostValidator: UpstreamHostValidator | null = null;

export function setUpstreamHostValidator(validator: UpstreamHostValidator | null): void {
  upstreamHostValidator = validator;
}

export async function validateUpstreamHost(hostname: string): Promise<void> {
  if (isBlockedHost(hostname)) {
    throw new Error("Upstream base_url host is not permitted");
  }
  if (upstreamHostValidator) {
    await upstreamHostValidator(hostname);
  }
}

export function isBlockedHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!h) return true;
  if (h.startsWith("[") || h.endsWith("]") || h.includes(":")) return true;
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".arpa")
  ) {
    return true;
  }
  const labels = h.split(".");
  if (labels.every((part) => /^(?:0x[0-9a-f]+|\d+)$/i.test(part))) {
    return true;
  }
  if (!h.includes(".")) return true;
  return false;
}

/**
 * Parses and pins an upstream URL to `service.base_url`, preventing SSRF,
 * authority confusion (`//evil.com`, `@evil.com`), base-path escape, and `..` path traversal.
 */
export function buildPinnedUpstreamUrl(baseUrl: string, pathAndQuery: string): URL {
  const base = new URL(baseUrl);
  if (base.protocol !== "https:") {
    throw new Error("Upstream base_url must be https://");
  }
  if (base.username || base.password) {
    throw new Error("Upstream base_url must not contain credentials");
  }
  if (base.port && base.port !== "443") {
    throw new Error("Upstream base_url must use default HTTPS port 443");
  }
  if (isBlockedHost(base.hostname)) {
    throw new Error("Upstream base_url host is not permitted");
  }

  const basePath = base.pathname.replace(/\/+$/, "");
  const raw = pathAndQuery.startsWith("/") ? pathAndQuery : `/${pathAndQuery}`;
  const qIdx = raw.indexOf("?");
  const rawPath = qIdx === -1 ? raw : raw.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? "" : raw.slice(qIdx);

  if (rawPath.includes("//") || rawPath.includes("@")) {
    throw new Error("Rejected suspicious authority characters in path");
  }

  // Reject any literal or percent-encoded '..' segment before normalization
  const segments = rawPath.split("/");
  for (const seg of segments) {
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      throw new Error("Malformed percent-encoding in path");
    }
    if (decoded === ".." || decoded === "." || decoded.includes("/") || decoded.includes("\\")) {
      throw new Error("Rejected path traversal segment");
    }
  }

  const joined = `${basePath}${rawPath}${rawQuery}`;
  const parsed = new URL(joined, base.origin);
  if (parsed.origin !== base.origin || parsed.protocol !== "https:") {
    throw new Error("Upstream URL origin mismatch");
  }
  if (basePath && parsed.pathname !== basePath && !parsed.pathname.startsWith(`${basePath}/`)) {
    throw new Error("Upstream URL escaped base path");
  }
  return parsed;
}

export type HeaderPair = [string, string];

export function stripInboundHeaders(
  headers: HeaderPair[],
  service?: Pick<ServiceDef, "auth_in" | "auth_header">,
): HeaderPair[] {
  return headers.filter(([name, value]) => {
    const lower = name.toLowerCase();
    if (shouldStripHeader(lower, service)) return false;
    if (NOOOPS_TOKEN_VALUE_RE.test(value)) return false;
    if ((lower === "x-api-key" || lower === "xi-api-key") && NOOOPS_TOKEN_VALUE_RE.test(value)) return false;
    return true;
  });
}

function percentEncodeStrict(s: string): string {
  let out = "";
  for (const b of new TextEncoder().encode(s)) {
    if (
      (b >= 0x41 && b <= 0x5a) ||
      (b >= 0x61 && b <= 0x7a) ||
      (b >= 0x30 && b <= 0x39) ||
      b === 0x2d ||
      b === 0x5f ||
      b === 0x2e ||
      b === 0x7e
    ) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

function decodeQueryName(rawName: string): string {
  try {
    return decodeURIComponent(rawName.replace(/\+/g, " "));
  } catch {
    return rawName;
  }
}

export function setQueryCredential(url: URL, paramName: string, secretValue: string): URL {
  const out = new URL(url.toString());
  const rawQuery = out.search.startsWith("?") ? out.search.slice(1) : out.search;
  const kept: string[] = [];

  if (rawQuery) {
    for (const pair of rawQuery.split("&")) {
      if (!pair) continue;
      const eqIdx = pair.indexOf("=");
      const rawName = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
      if (decodeQueryName(rawName) === paramName) {
        continue;
      }
      kept.push(pair);
    }
  }

  kept.push(`${paramName}=${percentEncodeStrict(secretValue)}`);
  out.search = `?${kept.join("&")}`;
  return out;
}

export function applyCredentialInjection(
  inboundHeaders: HeaderPair[],
  pinnedUrl: URL,
  service: ServiceDef,
  credentialValue: string,
): { headers: HeaderPair[]; url: URL } {
  const headers = stripInboundHeaders(inboundHeaders, service);

  if (service.auth_in === "header") {
    const headerName = service.auth_header!;
    const prefix = service.auth_prefix ?? "";
    headers.push([headerName, `${prefix}${credentialValue}`]);
    return { headers, url: pinnedUrl };
  }

  if (service.auth_in === "query") {
    const url = setQueryCredential(pinnedUrl, service.auth_param!, credentialValue);
    return { headers, url };
  }

  // google_sa: credentialValue is the minted OAuth2 access token, never the private key
  headers.push(["Authorization", `Bearer ${credentialValue}`]);
  return { headers, url: pinnedUrl };
}

function stripQueryParamFromHeader(value: string, paramName: string): string {
  return value.replace(/\?([^\s<>"',;#]*)/g, (_match, query: string) => {
    const kept = query
      .split("&")
      .filter((pair) => {
        if (!pair) return false;
        const eqIdx = pair.indexOf("=");
        const rawName = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
        return decodeQueryName(rawName) !== paramName;
      });
    return kept.length > 0 ? `?${kept.join("&")}` : "";
  });
}

const MIN_CREDENTIAL_ECHO_LEN = 8;

export function scrubResponseHeaders(headers: HeaderPair[], service: ServiceDef, credential?: string): HeaderPair[] {
  const forms = credential && credential.length >= MIN_CREDENTIAL_ECHO_LEN ? credentialForms(credential) : [];
  const out: HeaderPair[] = [];
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (
      lower === "transfer-encoding" ||
      lower === "connection" ||
      lower === "keep-alive" ||
      lower === "upgrade" ||
      lower === "set-cookie" ||
      lower === "cache-control" ||
      lower === "pragma" ||
      lower === "expires" ||
      lower === "access-control-allow-origin" ||
      lower === "access-control-allow-credentials"
    ) {
      continue;
    }

    if (service.auth_in === "query" && service.auth_param && value.includes("?")) {
      const clean = stripQueryParamFromHeader(value, service.auth_param);
      if (!forms.some((form) => clean.includes(form))) out.push([name, clean]);
    } else {
      if (!forms.some((form) => value.includes(form))) out.push([name, value]);
    }
  }
  return out;
}

export function pathOnly(pathAndQuery: string): string {
  const idx = pathAndQuery.indexOf("?");
  return idx === -1 ? pathAndQuery : pathAndQuery.slice(0, idx);
}

// Scan bytes without decoding binary responses. Hold only a possible prefix
// between chunks so streaming responses can continue without buffering them.
export function guardCredentialEcho(
  body: ReadableStream<Uint8Array> | null,
  credential: string,
  onLeak?: () => void | Promise<void>,
) {
  if (!body || !credential || credential.length < MIN_CREDENTIAL_ECHO_LEN) return body;
  const encoder = new TextEncoder();
  const needles = credentialForms(credential).map((form) => encoder.encode(form));
  const reader = body.getReader();
  let pending = new Uint8Array(0);
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          if (pending.length) controller.enqueue(pending);
          controller.close();
          return;
        }
        const bytes = new Uint8Array(pending.length + value.length);
        bytes.set(pending);
        bytes.set(value, pending.length);
        let end = bytes.length;
        for (const needle of needles) {
          for (let i = bytes.indexOf(needle[0]!); i !== -1; i = bytes.indexOf(needle[0]!, i + 1)) {
            let j = 1;
            while (j < needle.length && bytes[i + j] === needle[j]) j++;
            if (j === needle.length) {
              if (onLeak) {
                try {
                  await onLeak();
                } catch {
                  /* best-effort telemetry */
                }
              }
              controller.error(new Error("Upstream echoed a credential"));
              await reader.cancel();
              return;
            }
            if (i + j === bytes.length) {
              end = Math.min(end, i);
              break;
            }
          }
        }
        pending = bytes.slice(end);
        if (end) {
          controller.enqueue(bytes.subarray(0, end));
          return;
        }
      }
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
}

function toBase64Bytes(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function credentialForms(value: string): string[] {
  if (value.length < MIN_CREDENTIAL_ECHO_LEN) return [];
  const rawBytes = new TextEncoder().encode(value);
  const strict = percentEncodeStrict(value);
  const uriEncoded = encodeURIComponent(value);
  const b64 = toBase64Bytes(rawBytes);
  const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  // Phase-shifted Base64 substrings catch secrets embedded after prefixes like "Bearer " (7 % 3 == 1)
  // or "Bot " (4 % 3 == 1). Trim boundary chars affected by adjacent prefix/suffix bytes.
  const shift1Bytes = new Uint8Array(1 + rawBytes.length);
  shift1Bytes.set(rawBytes, 1);
  const shift1Full = toBase64Bytes(shift1Bytes).replace(/=+$/, "");
  const shift1Trim = rawBytes.length % 3 === 2 ? shift1Full.slice(2) : shift1Full.slice(2, -1);

  const shift2Bytes = new Uint8Array(2 + rawBytes.length);
  shift2Bytes.set(rawBytes, 2);
  const shift2Full = toBase64Bytes(shift2Bytes).replace(/=+$/, "");
  const shift2Trim = rawBytes.length % 3 === 1 ? shift2Full.slice(4) : shift2Full.slice(4, -1);

  const forms: string[] = [
    value,
    strict,
    strict.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()),
    uriEncoded,
    uriEncoded.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()),
    JSON.stringify(value).slice(1, -1),
    b64,
    b64url,
    shift1Trim,
    shift2Trim,
  ];
  return [...new Set(forms.filter((f) => f.length >= MIN_CREDENTIAL_ECHO_LEN))];
}
