import { ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { Test, type TestingModule } from '@nestjs/testing';
import { AuthService } from '../../src/auth/auth.service';
import { UnifiedAuthGuard } from '../../src/auth/guards/unified-auth.guard';
import { CookieService } from '../../src/auth/services/cookie.service';
import { OtpService } from '../../src/auth/services/otp.service';
import { PasswordService } from '../../src/auth/services/password.service';
import { SessionService } from '../../src/auth/services/session.service';
import { TokenService } from '../../src/auth/services/token.service';
import { EmailService } from '../../src/email/email.service';
import type { EmailTemplate } from '../../src/email/templates';
import { PrismaService } from '../../src/prisma/prisma.service';
import { UsersService } from '../../src/users/users.service';
import { FakePrisma } from './fake-prisma';

export const TEST_CONFIG: Record<string, string> = {
  CLERK_SECRET_KEY: 'sk_test_mock_clerk_secret_key_for_tests',
  FRONTEND_URL: 'http://localhost:3000',
  JWT_ACCESS_SECRET: 'test_jwt_access_secret_at_least_32_characters_long',
  AUTH_HASH_SECRET: 'test_auth_hash_secret_at_least_32_characters_long',
  JWT_ACCESS_EXPIRES: '15m',
  JWT_REFRESH_EXPIRES: '7d',
  NODE_ENV: 'test',
};

export interface AuthTestHarness {
  module: TestingModule;
  prisma: FakePrisma;
  emailService: { send: jest.Mock<Promise<boolean>, [string, EmailTemplate]> };
  authService: AuthService;
  passwordService: PasswordService;
  tokenService: TokenService;
  otpService: OtpService;
  sessionService: SessionService;
  cookieService: CookieService;
  usersService: UsersService;
  unifiedGuard: UnifiedAuthGuard;
  latestOtp: () => string;
}

export async function createAuthHarness(): Promise<AuthTestHarness> {
  const prisma = new FakePrisma();
  const emailService = {
    send: jest.fn<Promise<boolean>, [string, EmailTemplate]>().mockResolvedValue(true),
  };

  const module = await Test.createTestingModule({
    imports: [JwtModule.register({})],
    providers: [
      AuthService,
      PasswordService,
      TokenService,
      OtpService,
      SessionService,
      CookieService,
      UnifiedAuthGuard,
      UsersService,
      { provide: PrismaService, useValue: prisma },
      {
        provide: ConfigService,
        useValue: {
          get: (key: string) => TEST_CONFIG[key],
        },
      },
      { provide: EmailService, useValue: emailService },
    ],
  }).compile();

  await module.init();

  const latestOtp = () => {
    const calls = emailService.send.mock.calls;
    if (calls.length === 0) {
      throw new Error('No email was sent');
    }
    const template = calls[calls.length - 1][1];
    const match = /\b(\d{6})\b/.exec(template.text);
    if (!match) {
      throw new Error('No OTP found in email template');
    }
    return match[1];
  };

  return {
    module,
    prisma,
    emailService,
    authService: module.get(AuthService),
    passwordService: module.get(PasswordService),
    tokenService: module.get(TokenService),
    otpService: module.get(OtpService),
    sessionService: module.get(SessionService),
    cookieService: module.get(CookieService),
    usersService: module.get(UsersService),
    unifiedGuard: module.get(UnifiedAuthGuard),
    latestOtp,
  };
}

export async function createVerifiedUser(
  harness: AuthTestHarness,
  email = 'jane@example.com',
  password = 'Str0ng!Passphrase',
  name = 'Jane Doe',
): Promise<{ userId: string; accessToken: string; refreshToken: string; csrfToken: string }> {
  await harness.authService.signup({ name, email, password });
  await harness.authService.verifyEmail({ email, otp: harness.latestOtp() });
  const session = await harness.authService.login({ email, password });
  return {
    userId: session.user.id,
    accessToken: session.accessToken,
    refreshToken: session.refreshToken,
    csrfToken: session.csrfToken,
  };
}
