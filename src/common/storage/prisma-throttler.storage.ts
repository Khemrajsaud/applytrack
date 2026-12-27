import { Injectable } from '@nestjs/common';
import type { ThrottlerStorage } from '@nestjs/throttler';
import { PrismaService } from '../../prisma/prisma.service';

interface RateLimitRow {
  hits: number;
  expires_at: Date;
  blocked_until: Date | null;
}

interface StorageRecord {
  totalHits: number;
  timeToExpire: number;
  isBlocked: boolean;
  timeToBlockExpire: number;
}

/**
 * PostgreSQL-backed ThrottlerStorage so rate limits are shared across all
 * backend instances (required for multi-instance production deployments).
 */
@Injectable()
export class PrismaThrottlerStorage implements ThrottlerStorage {
  constructor(private readonly prisma: PrismaService) {}

  async increment(
    key: string,
    ttl: number,
    limit: number,
    blockDuration: number,
    _throttlerName: string,
  ): Promise<StorageRecord> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttl);
    const blockedCandidate = new Date(now.getTime() + blockDuration);

    const rows = await this.prisma.$queryRaw<RateLimitRow[]>`
      INSERT INTO "rate_limit_records" ("key", "hits", "expires_at", "updated_at")
      VALUES (${key}, 1, ${expiresAt}, ${now})
      ON CONFLICT ("key") DO UPDATE
      SET "hits" = CASE
            WHEN "rate_limit_records"."expires_at" <= ${now} THEN 1
            ELSE "rate_limit_records"."hits" + 1
          END,
          "expires_at" = CASE
            WHEN "rate_limit_records"."expires_at" <= ${now} THEN ${expiresAt}
            ELSE "rate_limit_records"."expires_at"
          END,
          "blocked_until" = CASE
            WHEN "rate_limit_records"."expires_at" <= ${now} THEN NULL
            WHEN "rate_limit_records"."hits" + 1 > ${limit}
              THEN COALESCE("rate_limit_records"."blocked_until", ${blockedCandidate})
            ELSE "rate_limit_records"."blocked_until"
          END,
          "updated_at" = ${now}
      RETURNING "hits", "expires_at", "blocked_until"
    `;

    const row = rows?.[0];
    const totalHits = Number(row?.hits ?? 1);
    const blockedUntil = row?.blocked_until ? new Date(row.blocked_until) : null;
    const isBlocked =
      totalHits > limit || (blockedUntil !== null && blockedUntil > now);

    // Opportunistic bounded cleanup of stale rows (1% of requests).
    if (Math.random() < 0.01) {
      await this.prisma.rateLimitRecord
        .deleteMany({
          where: { expiresAt: { lt: new Date(now.getTime() - 3_600_000) } },
        })
        .catch(() => undefined);
    }

    const recordExpiresAt = row?.expires_at ? new Date(row.expires_at) : expiresAt;

    return {
      totalHits,
      timeToExpire: Math.max(
        0,
        Math.ceil((recordExpiresAt.getTime() - now.getTime()) / 1000),
      ),
      isBlocked,
      timeToBlockExpire:
        blockedUntil && blockedUntil > now
          ? Math.ceil((blockedUntil.getTime() - now.getTime()) / 1000)
          : 0,
    };
  }
}
