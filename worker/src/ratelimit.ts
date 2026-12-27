export async function checkAndIncrementRateLimit(
  db: D1Database,
  bucketKey: string,
  perMinute: number,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  if (perMinute === 0) return { allowed: true, retryAfterSec: 0 };
  if (perMinute < 0) {
    return { allowed: false, retryAfterSec: 60 };
  }

  const windowStart = Math.floor(nowSec / 60) * 60;
  const deviceId = bucketKey.split(":")[0] ?? "";

  // Single atomic conditional upsert:
  // - Requires the owning device to still exist (prevents repopulating erased counters).
  // - Resets count to 1 on minute rollover, or increments only while count < perMinute.
  // - Returns the resulting row only when admitted.
  const admitted = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, window_start, count)
       SELECT ?, ?, 1 FROM devices WHERE id = ?
       ON CONFLICT(bucket_key) DO UPDATE SET
         window_start = excluded.window_start,
         count = CASE
           WHEN rate_limits.window_start != excluded.window_start THEN 1
           ELSE rate_limits.count + 1
         END
       WHERE rate_limits.window_start != excluded.window_start OR rate_limits.count < ?
       RETURNING count`,
    )
    .bind(bucketKey, windowStart, deviceId, perMinute)
    .first<{ count: number }>();

  if (!admitted) {
    const retryAfterSec = Math.max(1, windowStart + 60 - nowSec);
    return { allowed: false, retryAfterSec };
  }

  return { allowed: true, retryAfterSec: 0 };
}
