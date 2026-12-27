import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomUUID } from 'node:crypto';
import type { Prisma } from '@prisma/client';
import { parseDurationMs } from '../../common/duration';
import { PrismaService } from '../../prisma/prisma.service';
import { TokenService } from './token.service';

export interface IssuedSession {
  userId: string;
  accessToken: string;
  refreshToken: string;
  csrfToken: string;
  tokenFamilyId: string;
  refreshMaxAgeMs: number;
}

export type RotationResult = { ok: true; session: IssuedSession } | { ok: false };

@Injectable()
export class SessionService {
  private readonly refreshMaxAgeMs: number;

  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly tokenService: TokenService,
  ) {
    this.refreshMaxAgeMs = parseDurationMs(
      configService.get<string>('JWT_REFRESH_EXPIRES'),
      7 * 24 * 60 * 60 * 1000,
    );
  }

  async createSession(
    userId: string,
    tx: Prisma.TransactionClient = this.prisma,
    existingFamilyId?: string,
  ): Promise<IssuedSession> {
    const tokenFamilyId = existingFamilyId ?? randomUUID();
    const refreshToken = this.tokenService.generateSecureToken();
    const tokenHash = this.tokenService.hashSecretValue(
      refreshToken,
      'refresh-token',
    );

    await tx.refreshToken.create({
      data: {
        userId,
        tokenHash,
        tokenFamilyId,
        expiresAt: new Date(Date.now() + this.refreshMaxAgeMs),
      },
    });

    return {
      userId,
      accessToken: await this.tokenService.signAccessToken({
        userId,
        sessionId: tokenFamilyId,
      }),
      refreshToken,
      csrfToken: this.tokenService.generateSecureToken(32),
      tokenFamilyId,
      refreshMaxAgeMs: this.refreshMaxAgeMs,
    };
  }

  /**
   * Rotates a refresh token within its family. Reuse of an already-rotated or
   * revoked token revokes the entire family. Revocations persist even when the
   * final result is `ok: false` (no throw inside the committing transaction).
   */
  async rotate(rawRefreshToken: string): Promise<RotationResult> {
    const tokenHash = this.tokenService.hashSecretValue(
      rawRefreshToken,
      'refresh-token',
    );

    const result = await this.prisma.$transaction(async (tx) => {
      const now = new Date();
      const record = await tx.refreshToken.findUnique({
        where: { tokenHash },
      });

      if (!record) {
        return { ok: false as const };
      }

      if (record.revokedAt !== null || record.expiresAt <= now) {
        // Reuse of a rotated/revoked token compromises the whole session family.
        await tx.refreshToken.updateMany({
          where: {
            tokenFamilyId: record.tokenFamilyId,
            revokedAt: null,
          },
          data: { revokedAt: now, revokedReason: 'REUSE_DETECTED' },
        });
        return { ok: false as const };
      }

      const claimed = await tx.refreshToken.updateMany({
        where: {
          id: record.id,
          revokedAt: null,
          expiresAt: { gt: now },
        },
        data: {
          revokedAt: now,
          revokedReason: 'ROTATED',
          lastUsedAt: now,
        },
      });

      if (claimed.count === 0) {
        await tx.refreshToken.updateMany({
          where: {
            tokenFamilyId: record.tokenFamilyId,
            revokedAt: null,
          },
          data: { revokedAt: now, revokedReason: 'REUSE_DETECTED' },
        });
        return { ok: false as const };
      }

      const user = await tx.user.findUnique({
        where: { id: record.userId },
        select: { isActive: true },
      });

      if (!user?.isActive) {
        await tx.refreshToken.updateMany({
          where: {
            tokenFamilyId: record.tokenFamilyId,
            revokedAt: null,
          },
          data: { revokedAt: now, revokedReason: 'ACCOUNT_INACTIVE' },
        });
        return { ok: false as const };
      }

      const session = await this.createSession(
        record.userId,
        tx,
        record.tokenFamilyId,
      );

      return { ok: true as const, session };
    });

    return result;
  }

  async revokeSessionByToken(
    rawRefreshToken: string,
    reason: string,
  ): Promise<string | null> {
    const tokenHash = this.tokenService.hashSecretValue(
      rawRefreshToken,
      'refresh-token',
    );
    const now = new Date();

    return this.prisma.$transaction(async (tx) => {
      const record = await tx.refreshToken.findUnique({
        where: { tokenHash },
        select: { tokenFamilyId: true, revokedAt: true },
      });

      if (!record || record.revokedAt !== null) {
        return null;
      }

      await tx.refreshToken.updateMany({
        where: { tokenFamilyId: record.tokenFamilyId, revokedAt: null },
        data: { revokedAt: now, revokedReason: reason },
      });

      return record.tokenFamilyId;
    });
  }

  async revokeFamily(
    tokenFamilyId: string,
    reason: string,
  ): Promise<void> {
    await this.prisma.refreshToken.updateMany({
      where: { tokenFamilyId, revokedAt: null },
      data: { revokedAt: new Date(), revokedReason: reason },
    });
  }

  async revokeAllForUser(
    userId: string,
    reason: string,
    exceptFamilyId?: string | null,
  ): Promise<void> {
    await this.prisma.refreshToken.updateMany({
      where: {
        userId,
        revokedAt: null,
        ...(exceptFamilyId ? { tokenFamilyId: { not: exceptFamilyId } } : {}),
      },
      data: { revokedAt: new Date(), revokedReason: reason },
    });
  }
}
