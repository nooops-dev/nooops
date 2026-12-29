// Currency amounts are integer micro-USD. Prices are per million tokens in USD.
export interface Policy {
  models: string[];
  maxInput: number;
  maxOutput: number;
  inputPrice: number;
  outputPrice: number;
  daily: number;
  monthly: number;
}

export function validPolicy(p: Policy): boolean {
  return !!p && Array.isArray(p.models) && p.models.length > 0 && p.models.length <= 100 &&
    p.models.every(m => typeof m === "string" && /^[\w./:-]{1,128}$/.test(m)) &&
    [p.maxInput, p.maxOutput, p.daily, p.monthly].every(n => Number.isSafeInteger(n) && n > 0) &&
    [p.inputPrice, p.outputPrice].every(n => Number.isFinite(n) && n > 0) &&
    p.maxInput <= 1_000_000 && p.maxOutput <= 1_000_000;
}

function isValidSystemPrompt(system: unknown): boolean {
  if (typeof system === "string") return true;
  if (!Array.isArray(system)) return false;
  for (const block of system) {
    if (!block || typeof block !== "object" || Array.isArray(block)) return false;
    const obj = block as Record<string, unknown>;
    if (obj.type !== "text" || typeof obj.text !== "string") return false;
    for (const k of Object.keys(obj)) {
      if (k === "type" || k === "text") continue;
      if (k === "cache_control") {
        const cc = obj.cache_control;
        if (
          !cc ||
          typeof cc !== "object" ||
          Array.isArray(cc) ||
          (cc as Record<string, unknown>).type !== "ephemeral" ||
          Object.keys(cc).length !== 1
        ) {
          return false;
        }
        continue;
      }
      return false;
    }
  }
  return true;
}

function isValidStreamOptions(streamOptions: unknown): boolean {
  if (!streamOptions || typeof streamOptions !== "object" || Array.isArray(streamOptions)) return false;
  const obj = streamOptions as Record<string, unknown>;
  const keys = Object.keys(obj);
  return keys.length === 1 && keys[0] === "include_usage" && obj.include_usage === true;
}

export function estimate(p: Policy, path: string, text: string) {
  if (!validPolicy(p) || !["/v1/chat/completions", "/chat/completions", "/api/v1/chat/completions", "/v1/messages"].includes(path)) return;
  let data: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
    data = parsed as Record<string, unknown>;
  } catch {
    return;
  }
  if (typeof data.model !== "string" || !p.models.includes(data.model) || !Array.isArray(data.messages) || !data.messages.length) return;
  const field = path !== "/v1/messages" && "max_completion_tokens" in data ? "max_completion_tokens" : "max_tokens";
  const allowedKeys = new Set(["model", "messages", field, "stream", "temperature", "system", "stream_options"]);
  if (Object.keys(data).some((k) => !allowedKeys.has(k))) return;
  if ("stream" in data && typeof data.stream !== "boolean") return;
  if ("temperature" in data && !Number.isFinite(data.temperature)) return;
  if ("system" in data && !isValidSystemPrompt(data.system)) return;
  if ("stream_options" in data && !isValidStreamOptions(data.stream_options)) return;
  const output = data[field];
  if (typeof output !== "number" || !Number.isSafeInteger(output) || output <= 0 || output > p.maxOutput) return;
  // Restrict the estimate to plain text. Exclude media, tools, remote content and fan-out.
  for (const m of data.messages) {
    if (!m || typeof m !== "object" || Array.isArray(m)) return;
    const msg = m as Record<string, unknown>;
    if (!["user", "assistant", "system"].includes(String(msg.role)) || typeof msg.content !== "string" ||
        Object.keys(msg).length !== 2) return;
  }
  const normalized = JSON.stringify(data);
  const input = new TextEncoder().encode(normalized).length + 16 * data.messages.length;
  const hasCacheControl = normalized.includes('"cache_control"');
  const billableInput = hasCacheControl ? Math.ceil(input * 1.25) : input;
  const cost = Math.ceil(billableInput * p.inputPrice + output * p.outputPrice);
  if (input > p.maxInput || !Number.isSafeInteger(cost) || cost <= 0) return;
  return { input, output, cost, normalized };
}

export async function reserve(db: D1Database, id: string, policy: string,
  usage: NonNullable<ReturnType<typeof estimate>>, now = new Date(Date.now())) {
  const day = now.toISOString().slice(0, 10);
  const month = day.slice(0, 7);
  const { daily, monthly } = JSON.parse(policy) as Policy;
  // The policy equality guard also rejects requests racing a policy edit.
  const result = await db.prepare(`UPDATE inference_budgets SET
    daily_reserved = (CASE WHEN day = ? THEN daily_reserved ELSE 0 END) + ?, day = ?,
    monthly_reserved = (CASE WHEN month = ? THEN monthly_reserved ELSE 0 END) + ?, month = ?,
    requests = requests + 1, estimated_input = estimated_input + ?, reserved_output = reserved_output + ?
    WHERE secret_id = ? AND policy = ? AND day <= ?
      AND (CASE WHEN day = ? THEN daily_reserved ELSE 0 END) + ? <= ?
      AND (CASE WHEN month = ? THEN monthly_reserved ELSE 0 END) + ? <= ?`)
    .bind(day, usage.cost, day, month, usage.cost, month, usage.input, usage.output,
      id, policy, day, day, usage.cost, daily, month, usage.cost, monthly).run();
  return result.meta.changes === 1;
}

export interface BudgetReservation {
  secretId: string;
  cost: number;
  input: number;
  output: number;
  day: string;
  month: string;
}

/**
 * Refunds a pre-reserved inference budget slot when an upstream call fails
 * (network error or HTTP status >= 400) or when a pre-flight hold/check aborts forwarding.
 */
export async function refundBudgetReservation(
  db: D1Database,
  reservation: BudgetReservation,
): Promise<void> {
  if (!Number.isSafeInteger(reservation.cost) || reservation.cost <= 0) return;
  await db
    .prepare(
      `UPDATE inference_budgets
       SET daily_reserved = CASE WHEN day = ? THEN MAX(0, daily_reserved - ?) ELSE daily_reserved END,
           monthly_reserved = CASE WHEN month = ? THEN MAX(0, monthly_reserved - ?) ELSE monthly_reserved END,
           requests = MAX(0, requests - 1),
           estimated_input = MAX(0, estimated_input - ?),
           reserved_output = MAX(0, reserved_output - ?)
       WHERE secret_id = ?`,
    )
    .bind(
      reservation.day,
      reservation.cost,
      reservation.month,
      reservation.cost,
      reservation.input,
      reservation.output,
      reservation.secretId,
    )
    .run();
}

export interface LlmUsage {
  inputTokens: number;
  outputTokens: number;
  model?: string;
}

/**
 * Extracts token usage from an OpenAI/DeepSeek/OpenRouter/Groq, Anthropic, or Gemini JSON response body.
 * Returns null if the body is not valid JSON or lacks numeric usage counters.
 */
export function extractLlmUsage(bodyText: string): LlmUsage | null {
  let data: unknown;
  try {
    data = JSON.parse(bodyText);
  } catch {
    return null;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const obj = data as Record<string, unknown>;
  const respObj =
    obj.response && typeof obj.response === "object" && !Array.isArray(obj.response)
      ? (obj.response as Record<string, unknown>)
      : null;
  const usage = obj.usage ?? obj.usageMetadata ?? respObj?.usage ?? respObj?.usageMetadata;
  if (!usage || typeof usage !== "object" || Array.isArray(usage)) return null;
  const u = usage as Record<string, unknown>;

  const baseInput =
    typeof u.prompt_tokens === "number" && Number.isFinite(u.prompt_tokens)
      ? u.prompt_tokens
      : typeof u.input_tokens === "number" && Number.isFinite(u.input_tokens)
        ? u.input_tokens
        : typeof u.promptTokenCount === "number" && Number.isFinite(u.promptTokenCount)
          ? u.promptTokenCount
          : null;
  // Anthropic prompt caching reports the bulk of billed prompt tokens separately from input_tokens.
  const cacheCreate =
    typeof u.cache_creation_input_tokens === "number" && Number.isFinite(u.cache_creation_input_tokens)
      ? Math.max(0, u.cache_creation_input_tokens)
      : 0;
  const cacheRead =
    typeof u.cache_read_input_tokens === "number" && Number.isFinite(u.cache_read_input_tokens)
      ? Math.max(0, u.cache_read_input_tokens)
      : 0;
  const rawInput =
    baseInput !== null || cacheCreate > 0 || cacheRead > 0
      ? (baseInput ?? 0) + Math.ceil(cacheCreate * 1.25) + Math.ceil(cacheRead * 0.1)
      : null;
  const rawOutput =
    typeof u.completion_tokens === "number" && Number.isFinite(u.completion_tokens)
      ? u.completion_tokens
      : typeof u.output_tokens === "number" && Number.isFinite(u.output_tokens)
        ? u.output_tokens
        : typeof u.candidatesTokenCount === "number" && Number.isFinite(u.candidatesTokenCount)
          ? u.candidatesTokenCount
          : null;

  if (rawInput === null && rawOutput === null) return null;

  const inputTokens = rawInput !== null ? Math.max(0, Math.trunc(rawInput)) : 0;
  const outputTokens = rawOutput !== null ? Math.max(0, Math.trunc(rawOutput)) : 0;
  const rawModel =
    typeof obj.model === "string"
      ? obj.model
      : typeof obj.modelVersion === "string"
        ? obj.modelVersion
        : typeof respObj?.model === "string"
          ? respObj.model
          : "";
  const model = rawModel.trim() || undefined;

  return {
    inputTokens,
    outputTokens,
    ...(model ? { model } : {}),
  };
}

/**
 * Extracts token usage from an SSE (`text/event-stream`) LLM response body.
 * Supports OpenAI/DeepSeek/OpenRouter/Groq/Gemini final usage events and Anthropic
 * `message_start` + `message_delta` events.
 */
export function extractSseLlmUsage(sseText: string): LlmUsage | null {
  let inputTokens = 0;
  let outputTokens = 0;
  let sawUsage = false;
  let model: string | undefined;

  for (const rawLine of sseText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith("data:")) continue;
    const payload = line.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;

    const direct = extractLlmUsage(payload);
    if (direct) {
      inputTokens = Math.max(inputTokens, direct.inputTokens);
      outputTokens = Math.max(outputTokens, direct.outputTokens);
      if (direct.model) model = direct.model;
      sawUsage = true;
      continue;
    }

    try {
      const parsed = JSON.parse(payload) as Record<string, unknown>;
      const msg = parsed?.message;
      if (msg && typeof msg === "object" && !Array.isArray(msg)) {
        const msgObj = msg as Record<string, unknown>;
        if (typeof msgObj.model === "string" && msgObj.model.trim()) {
          model = msgObj.model.trim();
        }
        const nested = extractLlmUsage(JSON.stringify(msgObj));
        if (nested) {
          inputTokens = Math.max(inputTokens, nested.inputTokens);
          outputTokens = Math.max(outputTokens, nested.outputTokens);
          sawUsage = true;
        }
      }
    } catch {
      /* ignore non-JSON SSE lines */
    }
  }

  if (!sawUsage) return null;
  return { inputTokens, outputTokens, ...(model ? { model } : {}) };
}

interface TokenPrice {
  input: number;  // USD per 1M tokens (= micro-USD per token)
  output: number; // USD per 1M tokens (= micro-USD per token)
}

const MODEL_PRICING: ReadonlyArray<readonly [prefix: string, price: TokenPrice]> = [
  ["claude-3-opus", { input: 15, output: 75 }],
  ["claude-opus", { input: 15, output: 75 }],
  ["claude-3-7-sonnet", { input: 3, output: 15 }],
  ["claude-3-5-sonnet", { input: 3, output: 15 }],
  ["claude-sonnet", { input: 3, output: 15 }],
  ["claude-3-5-haiku", { input: 1, output: 5 }],
  ["claude-haiku", { input: 1, output: 5 }],
  ["gpt-4o-mini", { input: 0.15, output: 0.6 }],
  ["gpt-4o", { input: 2.5, output: 10 }],
  ["gpt-4-turbo", { input: 10, output: 30 }],
  ["gpt-4", { input: 30, output: 60 }],
  ["gpt-5", { input: 5, output: 15 }],
  ["o1-mini", { input: 1.1, output: 4.4 }],
  ["o3-mini", { input: 1.1, output: 4.4 }],
  ["o4-mini", { input: 1.1, output: 4.4 }],
  ["o1", { input: 15, output: 60 }],
  ["o3", { input: 15, output: 60 }],
  ["deepseek", { input: 0.55, output: 2.19 }],
  ["gemini-2.5-pro", { input: 2.5, output: 10 }],
  ["gemini-1.5-pro", { input: 2.5, output: 10 }],
  ["gemini", { input: 0.5, output: 2 }],
  ["mistral", { input: 2, output: 6 }],
  ["grok", { input: 3, output: 15 }],
];

const SERVICE_DEFAULT_PRICING: Record<string, TokenPrice> = {
  openai: { input: 2.5, output: 10 },
  anthropic: { input: 3, output: 15 },
  deepseek: { input: 0.55, output: 2.19 },
  openrouter: { input: 3, output: 15 },
  gemini: { input: 1.25, output: 5 },
  xai: { input: 3, output: 15 },
  mistral: { input: 2, output: 6 },
  groq: { input: 0.5, output: 1 },
};

const FALLBACK_PRICING: TokenPrice = { input: 3, output: 15 };

/**
 * Estimates integer micro-USD cost using conservative per-model or per-service pricing.
 * Always returns at least 1 when any tokens were consumed.
 */
export function estimateMicroUsd(
  service: string,
  model: string | undefined,
  inputTokens: number,
  outputTokens: number,
): number {
  const inTok = Number.isFinite(inputTokens) && inputTokens > 0 ? Math.trunc(inputTokens) : 0;
  const outTok = Number.isFinite(outputTokens) && outputTokens > 0 ? Math.trunc(outputTokens) : 0;
  if (inTok === 0 && outTok === 0) return 0;

  let price: TokenPrice | undefined;
  const normalizedModel = model?.trim().toLowerCase() ?? "";
  if (normalizedModel) {
    const bare = normalizedModel.includes("/") ? normalizedModel.split("/").pop()! : normalizedModel;
    for (const [prefix, p] of MODEL_PRICING) {
      if (normalizedModel.startsWith(prefix) || bare.startsWith(prefix)) {
        price = p;
        break;
      }
    }
  }
  if (!price) {
    price = SERVICE_DEFAULT_PRICING[service.toLowerCase()] ?? FALLBACK_PRICING;
  }

  const rawMicroUsd = inTok * price.input + outTok * price.output;
  return Math.max(1, Math.ceil(rawMicroUsd));
}

/**
 * Computes integer micro-USD cost using a secret's configured inference budget Policy pricing.
 */
export function policyMicroUsd(policy: Policy, inputTokens: number, outputTokens: number): number {
  const inTok = Number.isFinite(inputTokens) && inputTokens > 0 ? Math.trunc(inputTokens) : 0;
  const outTok = Number.isFinite(outputTokens) && outputTokens > 0 ? Math.trunc(outputTokens) : 0;
  if (inTok === 0 && outTok === 0) return 0;
  return Math.max(1, Math.ceil(inTok * policy.inputPrice + outTok * policy.outputPrice));
}

/**
 * Non-destructively reconciles an inference_budgets row when actual provider cost
 * differs from the conservative pre-call reservation.
 */
export async function reconcileBudgetUsage(
  db: D1Database,
  secretId: string,
  reservedCost: number,
  actualCost: number,
  now = new Date(Date.now()),
): Promise<void> {
  if (!Number.isSafeInteger(reservedCost) || !Number.isSafeInteger(actualCost) || actualCost < 0) return;
  const delta = actualCost - reservedCost;
  if (delta === 0) return;
  const day = now.toISOString().slice(0, 10);
  const month = day.slice(0, 7);
  await db
    .prepare(
      `UPDATE inference_budgets
       SET daily_reserved = CASE WHEN day = ? THEN MAX(0, daily_reserved + ?) ELSE daily_reserved END,
           monthly_reserved = CASE WHEN month = ? THEN MAX(0, monthly_reserved + ?) ELSE monthly_reserved END
       WHERE secret_id = ?`,
    )
    .bind(day, delta, month, delta, secretId)
    .run();
}
