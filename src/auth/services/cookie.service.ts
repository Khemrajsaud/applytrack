import {
  ForbiddenException,
  Injectable,
  type ExecutionContext,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request, Response } from 'express';
import { TokenService } from './token.service';

export const REFRESH_COOKIE = 'applytrack_refresh';
export const CSRF_COOKIE = 'applytrack_csrf';
export const CSRF_HEADER = 'x-csrf-token';

export type CookieRequest = Request;

@Injectable()
export class CookieService {
  private readonly secure: boolean;

  constructor(
    configService: ConfigService,
    private readonly tokenService: TokenService,
  ) {
    this.secure = configService.get<string>('NODE_ENV') === 'production';
  }

  setAuthCookies(
    res: Response,
    tokens: { refreshToken: string; csrfToken: string; maxAgeMs: number },
  ): void {
    res.cookie(REFRESH_COOKIE, tokens.refreshToken, {
      httpOnly: true,
      secure: this.secure,
      sameSite: 'strict',
      path: '/api/v1/auth',
      maxAge: tokens.maxAgeMs,
    });

    res.cookie(CSRF_COOKIE, tokens.csrfToken, {
      httpOnly: false,
      secure: this.secure,
      sameSite: 'strict',
      path: '/',
      maxAge: tokens.maxAgeMs,
    });
  }

  clearAuthCookies(res: Response): void {
    res.clearCookie(REFRESH_COOKIE, {
      httpOnly: true,
      secure: this.secure,
      sameSite: 'strict',
      path: '/api/v1/auth',
    });
    res.clearCookie(CSRF_COOKIE, {
      httpOnly: false,
      secure: this.secure,
      sameSite: 'strict',
      path: '/',
    });
  }

  getRefreshToken(request: CookieRequest, bodyToken?: string): string | null {
    const cookieToken = request.cookies?.[REFRESH_COOKIE];
    if (cookieToken) {
      return cookieToken;
    }
    return bodyToken?.trim() || null;
  }

  /** Double-submit CSRF protection for cookie-authenticated state-changing requests. */
  assertCsrf(request: CookieRequest): void {
    const cookieToken = request.cookies?.[REFRESH_COOKIE];
    if (!cookieToken) {
      return; // No ambient auth cookie: Authorization header / JSON body is not CSRF-able.
    }

    const csrfCookie = request.cookies?.[CSRF_COOKIE];
    const csrfHeader = request.headers[CSRF_HEADER];
    const headerValue = Array.isArray(csrfHeader) ? csrfHeader[0] : csrfHeader;

    if (
      !csrfCookie ||
      !headerValue ||
      !this.tokenService.secureEquals(
        this.tokenService.csrfDigest(csrfCookie),
        this.tokenService.csrfDigest(headerValue),
      )
    ) {
      throw new ForbiddenException('Invalid CSRF token');
    }
  }

  assertCsrfFromContext(context: ExecutionContext): void {
    this.assertCsrf(context.switchToHttp().getRequest<CookieRequest>());
  }
}
