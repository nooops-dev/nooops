let csrfToken = "";

export class ApiError extends Error {
  constructor(message: string, public readonly status: number, public readonly pending = false,
    public readonly serviceUrls?: string[]) {
    super(message);
    this.name = "ApiError";
  }
}

export function setCsrfToken(token: string) {
  csrfToken = token;
}

async function send(path: string, init: RequestInit): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (!headers.has("content-type") && init.body) {
    headers.set("content-type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("x-csrf-token", csrfToken);
  }

  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: "include",
  });
  if (!resp.ok) {
    const data = (await resp.json().catch(() => ({}))) as {
      error?: string; pending?: boolean; code?: string; service_urls?: unknown;
    };
    if (path === "/api/backup/restore" && resp.status === 409 && data.code === "review_service_urls" &&
        Array.isArray(data.service_urls) && data.service_urls.every(url => typeof url === "string")) {
      throw new ApiError(data.error || "Review service destinations", 409, false, data.service_urls);
    }
    throw new ApiError(data.error || `Request failed (${resp.status})`, resp.status, data.pending === true);
  }
  return resp;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  return (await (await send(path, init)).json().catch(() => ({}))) as T;
}

/** For a file: the answer as it is. */
export async function apiBytes(path: string, init: RequestInit = {}): Promise<Blob> {
  return (await send(path, init)).blob();
}
