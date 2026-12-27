import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { requireSecret } from '../../common/config/secrets';
import { parseDurationMs } from '../../common/duration';
import type { AuthMethod } from '../interfaces/authenticated-request.interface';

export const ACCESS_TOKEN_ISSUER = 'applytrack';
export const ACCESS_TOKEN_AUDIENCE = 'applytrack-api';

export interface AccessTokenPayload {
  sub: string;
  authMethod: 'PASSWORD';
  sid: string | null;
  typ: 'access';
  iss: string;
  aud: string;
}

export type HashPurpose =
  | 'email-otp:EMAIL_VERIFICATION'
  | 'email-otp:PASSWORD_RESET'
  | 'email-otp:ACCOUNT_LINK'
  | 'refresh-token'
  | 'password-reset-grant'
  | 'csrf';

@Injectable()
export class TokenService {
  private readonly hashSecret: string;
  private readonly jwtSecret: string;
  private readonly accessExpiresSeconds: number;

  constructor(
    private readonly configService: ConfigService,
    private readonly jwtService: JwtService,
  ) {
    this.hashSecret = requireSecret(configService, 'AUTH_HASH_SECRET');
    this.jwtSecret = requireSecret(configService, 'JWT_ACCESS_SECRET');
    this.accessExpiresSeconds = Math.max(
      60,
      Math.floor(
        parseDurationMs(
          configService.get<string>('JWT_ACCESS_EXPIRES'),
          15 * 60 * 1000,
        ) / 1000,
      ),
    );
  }

  generateOtp(): string {
    return randomInt(0, 1_000_000).toString().padStart(6, '0');
  }

  generateSecureToken(bytes = 48): string {
    return randomBytes(bytes).toString('base64url');
  }

  /** Keyed HMAC hash. Never store plaintext OTPs, refresh tokens or reset grants. */
  hashSecretValue(value: string, purpose: HashPurpose): string {
    return createHmac('sha256', this.hashSecret)
      .update(`${purpose}:${value}`)
      .digest('hex');
  }

  csrfDigest(csrfToken: string): string {
    return createHash('sha256').update(csrfToken).digest('hex');
  }

  secureEquals(left: string, right: string): boolean {
    const leftBuffer = Buffer.from(left);
    const rightBuffer = Buffer.from(right);
    if (leftBuffer.length !== rightBuffer.length) {
      return false;
    }
    return timingSafeEqual(leftBuffer, rightBuffer);
  }

  /** Unverified claim used ONLY to route a token to its own trusted verifier. */
  decodeIssuer(token: string): string | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) {
        return null;
      }
      const payload = JSON.parse(
        Buffer.from(parts[1], 'base64url').toString('utf8'),
      ) as { iss?: unknown };
      return typeof payload.iss === 'string' ? payload.iss : null;
    } catch {
      return null;
    }
  }

  async signAccessToken(params: {
    userId: string;
    sessionId: string | null;
    authMethod?: Extract<AuthMethod, 'PASSWORD'>;
  }): Promise<string> {
    return this.jwtService.signAsync(
      {
        sub: params.userId,
        authMethod: params.authMethod ?? 'PASSWORD',
        sid: params.sessionId,
        typ: 'access',
      },
      {
        secret: this.jwtSecret,
        expiresIn: this.accessExpiresSeconds,
        issuer: ACCESS_TOKEN_ISSUER,
        audience: ACCESS_TOKEN_AUDIENCE,
      },
    );
  }

  async verifyAccessToken(token: string): Promise<AccessTokenPayload> {
    try {
      const payload = await this.jwtService.verifyAsync<AccessTokenPayload>(
        token,
        {
          secret: this.jwtSecret,
          issuer: ACCESS_TOKEN_ISSUER,
          audience: ACCESS_TOKEN_AUDIENCE,
        },
      );

      if (payload.typ !== 'access' || payload.authMethod !== 'PASSWORD') {
        throw new UnauthorizedException('Invalid access token');
      }

      return payload;
    } catch {
      throw new UnauthorizedException('Invalid or expired access token');
    }
  }
}
