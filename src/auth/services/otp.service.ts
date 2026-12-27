import { HttpException, HttpStatus, Injectable } from '@nestjs/common';
import { EmailOtpPurpose, type EmailOtp, type Prisma } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import { TokenService } from './token.service';

export type OtpTransaction = Prisma.TransactionClient;
export type OtpVerificationResult =
  | { ok: true; record: EmailOtp }
  | { ok: false };

export const INVALID_OTP_MESSAGE = 'Invalid or expired code';

@Injectable()
export class OtpService {
  static readonly TTL_MS = 5 * 60 * 1000;
  static readonly TTL_MINUTES = 5;
  static readonly MAX_ATTEMPTS = 5;
  static readonly RESEND_COOLDOWN_MS = 60 * 1000;

  constructor(
    private readonly prisma: PrismaService,
    private readonly tokenService: TokenService,
  ) {}

  /**
   * Issues (or rotates) the active OTP for an email/purpose. Cooldown and rotation
   * are enforced atomically with a conditional update, so concurrent requests
   * cannot issue two codes or send duplicate emails.
   * Returns null when a cooldown is active and `enforceCooldown` is false.
   */
  async issueOtp(
    tx: OtpTransaction,
    params: {
      userId?: string;
      email: string;
      purpose: EmailOtpPurpose;
      enforceCooldown?: boolean;
    },
  ): Promise<{ record: EmailOtp; otp: string } | null> {
    const now = new Date();
    const latest = await tx.emailOtp.findFirst({
      where: { email: params.email, purpose: params.purpose },
      orderBy: { lastSentAt: 'desc' },
    });

    if (
      latest &&
      now.getTime() - latest.lastSentAt.getTime() < OtpService.RESEND_COOLDOWN_MS
    ) {
      if (params.enforceCooldown === false) {
        return null;
      }
      throw new HttpException(
        'Please wait before requesting another code',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const otp = this.tokenService.generateOtp();
    const otpHash = this.tokenService.hashSecretValue(
      otp,
      `email-otp:${params.purpose}`,
    );
    const expiresAt = new Date(now.getTime() + OtpService.TTL_MS);

    if (latest) {
      // Atomically claim the cooldown slot and rotate this OTP row.
      const claimed = await tx.emailOtp.updateMany({
        where: { id: latest.id, lastSentAt: latest.lastSentAt },
        data: {
          otpHash,
          expiresAt,
          attempts: 0,
          consumedAt: null,
          lastSentAt: now,
          ...(params.userId ? { userId: params.userId } : {}),
        },
      });

      if (claimed.count === 0) {
        if (params.enforceCooldown === false) {
          return null;
        }
        throw new HttpException(
          'Please wait before requesting another code',
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }

      // Invalidate any other active OTPs for the same email/purpose.
      await tx.emailOtp.updateMany({
        where: {
          email: params.email,
          purpose: params.purpose,
          id: { not: latest.id },
          consumedAt: null,
        },
        data: { consumedAt: now },
      });

      return {
        record: { ...latest, otpHash, expiresAt, attempts: 0, consumedAt: null, lastSentAt: now },
        otp,
      };
    }

    // Invalidate stale active OTPs, then create the first row for this purpose.
    await tx.emailOtp.updateMany({
      where: {
        email: params.email,
        purpose: params.purpose,
        consumedAt: null,
      },
      data: { consumedAt: now },
    });

    const record = await tx.emailOtp.create({
      data: {
        userId: params.userId ?? null,
        email: params.email,
        otpHash,
        purpose: params.purpose,
        expiresAt,
        lastSentAt: now,
      },
    });

    return { record, otp };
  }

  /**
   * Atomically verifies and consumes an OTP. Both wrong and correct submissions
   * increment attempts; a consumed/expired/exhausted OTP can never be reused,
   * including under concurrent verification requests.
   *
   * Returns a result instead of throwing so failed attempts commit their
   * increment even when the caller's surrounding transaction aborts.
   */
  async verifyOtp(
    tx: OtpTransaction,
    params: {
      email: string;
      purpose: EmailOtpPurpose;
      otp: string;
      userId?: string;
    },
  ): Promise<OtpVerificationResult> {
    const now = new Date();
    const record = await tx.emailOtp.findFirst({
      where: { email: params.email, purpose: params.purpose },
      orderBy: { lastSentAt: 'desc' },
    });

    if (
      !record ||
      record.consumedAt !== null ||
      record.expiresAt <= now ||
      record.attempts >= OtpService.MAX_ATTEMPTS ||
      (params.userId && record.userId && record.userId !== params.userId)
    ) {
      return { ok: false };
    }

    const expectedHash = this.tokenService.hashSecretValue(
      params.otp,
      `email-otp:${params.purpose}`,
    );
    const matches = this.tokenService.secureEquals(record.otpHash, expectedHash);

    const updated = await tx.emailOtp.updateMany({
      where: {
        id: record.id,
        consumedAt: null,
        expiresAt: { gt: now },
        attempts: { lt: OtpService.MAX_ATTEMPTS },
      },
      data: matches
        ? { consumedAt: now, attempts: { increment: 1 } }
        : { attempts: { increment: 1 } },
    });

    if (updated.count === 0 || !matches) {
      return { ok: false };
    }

    return { ok: true, record: { ...record, consumedAt: now, attempts: record.attempts + 1 } };
  }

  async invalidateActive(
    tx: OtpTransaction,
    email: string,
    purpose: EmailOtpPurpose,
  ): Promise<void> {
    await tx.emailOtp.updateMany({
      where: { email, purpose, consumedAt: null },
      data: { consumedAt: new Date() },
    });
  }

  /** On delivery failure, prevent use of the unsent code and allow immediate resend. */
  async markSendFailed(otpId: string): Promise<void> {
    await this.prisma.emailOtp.updateMany({
      where: { id: otpId },
      data: { consumedAt: new Date(), lastSentAt: new Date(0) },
    });
  }
}
