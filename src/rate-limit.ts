import { BetterAuthError } from "better-auth";
import type { createAuthMiddleware } from "better-auth/api";

type AuthContext = Parameters<Parameters<typeof createAuthMiddleware>[0]>[0]["context"];

/** At most `max` requests in a window of `window` seconds that starts with the first one. */
export interface RateLimitRule {
  window: number;
  max: number;
}

/**
 * Counts requests by key, kept where Better Auth keeps its own rate-limit counts:
 * `rateLimit.customStorage`, secondary storage, the `rateLimit` table, or this
 * instance's memory, as `rateLimit.storage` says. Better Auth doesn't export its
 * limiter's storage, and keys every count by address and path.
 */
export function createRateLimiter() {
  const memory = new Map<string, { count: number; resetAtMs: number }>();
  let sweepAtMs = 0;
  const seconds = (resetAtMs: number, nowMs: number) =>
    Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));

  /** Counts one request. `null` when it is allowed, else the seconds until it would be. */
  return async function consume(
    context: AuthContext,
    key: string,
    rule: RateLimitRule,
    nowMs: number,
  ): Promise<number | null> {
    const custom = context.rateLimit.customStorage;
    if (custom) {
      const { allowed, retryAfter } = await custom.consume(key, rule);
      return allowed ? null : (retryAfter ?? rule.window);
    }
    const windowMs = rule.window * 1000;

    if (context.rateLimit.storage === "secondary-storage") {
      const increment = context.options.secondaryStorage?.increment;
      if (!increment) {
        throw new BetterAuthError(
          "Secondary-storage rate limiting requires SecondaryStorage.increment.",
        );
      }
      // The TTL is set when the counter is created, so the window starts with its first request.
      return (await increment(key, rule.window)) <= rule.max ? null : rule.window;
    }

    if (context.rateLimit.storage === "database") {
      // One row per key, with its window's end in `lastRequest`. Better Auth prunes rows by
      // that column, so a row stays until its window is over.
      const model = "rateLimit";
      const where = [{ field: "key", value: key }];
      const counted = await context.adapter.incrementOne({
        model,
        where: [
          ...where,
          { field: "lastRequest", operator: "gt", value: nowMs },
          { field: "count", operator: "lt", value: rule.max },
        ],
        increment: { count: 1 },
      });
      if (counted) return null;
      const restarted = await context.adapter.incrementOne({
        model,
        where: [...where, { field: "lastRequest", operator: "lte", value: nowMs }],
        increment: {},
        set: { count: 1, lastRequest: nowMs + windowMs },
      });
      if (restarted) return null;
      const row = await context.adapter.findOne<{ count: number; lastRequest: number }>({
        model,
        where,
      });
      if (row) {
        const resetAtMs = Number(row.lastRequest);
        if (resetAtMs > nowMs && row.count >= rule.max) return seconds(resetAtMs, nowMs);
        // Another request changed the row between the reads: count again.
        return consume(context, key, rule, nowMs);
      }
      try {
        await context.adapter.create({
          model,
          data: { key, count: 1, lastRequest: nowMs + windowMs },
        });
        return null;
      } catch (error) {
        // A unique violation means another request created the row: count against it.
        if (await context.adapter.findOne({ model, where }))
          return consume(context, key, rule, nowMs);
        throw error;
      }
    }

    const entry = memory.get(key);
    if (entry && entry.resetAtMs > nowMs) {
      if (entry.count >= rule.max) return seconds(entry.resetAtMs, nowMs);
      entry.count += 1;
      return null;
    }
    if (nowMs >= sweepAtMs) {
      for (const [stale, { resetAtMs }] of memory) if (resetAtMs <= nowMs) memory.delete(stale);
      sweepAtMs = nowMs + windowMs;
    }
    memory.set(key, { count: 1, resetAtMs: nowMs + windowMs });
    return null;
  };
}
