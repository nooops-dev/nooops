let csrfToken = "";

export class ApiError extends Error {
  constructor(message: string, public readonly status: number, public readonly pending = false) {
    super(message);
    this.name = "ApiError";
  }
}

export function setCsrfToken(token: string) {
  csrfToken = token;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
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

  const data = (await resp.json().catch(() => ({}))) as T & { error?: string; pending?: boolean };
  if (!resp.ok) {
    throw new ApiError(data.error || `Request failed (${resp.status})`, resp.status, data.pending === true);
  }
  return data;
}
