import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { verifyToken } from '@clerk/backend';
import { AuthProvider, type EmailOtpPurpose, Prisma } from '@prisma/client';
import { EmailService } from '../email/email.service';
import {
  passwordChangedTemplate,
  passwordResetOtpTemplate,
  verificationOtpTemplate,
} from '../email/templates';
import { PrismaService } from '../prisma/prisma.service';
import { safeUserSelect, UsersService, type SafeUser } from '../users/users.service';
import type { ChangePasswordDto } from './dto/change-password.dto';
import type { ForgotPasswordDto } from './dto/forgot-password.dto';
import type { LinkPasswordDto } from './dto/link-password.dto';
import type { LoginDto } from './dto/login.dto';
import type { ResetPasswordDto } from './dto/reset-password.dto';
import type { ResendOtpDto } from './dto/resend-otp.dto';
import type { SignupDto } from './dto/signup.dto';
import type { VerifyEmailDto } from './dto/verify-email.dto';
import type { VerifyResetOtpDto } from './dto/verify-reset-otp.dto';
import { INVALID_OTP_MESSAGE, OtpService } from './services/otp.service';
import { PasswordService } from './services/password.service';
import { SessionService, type IssuedSession } from './services/session.service';
import { TokenService } from './services/token.service';

const GENERIC_LOGIN_ERROR = 'Invalid email or password';
const GENERIC_FORGOT_PASSWORD_MESSAGE =
  'If an account exists, a password reset code has been sent.';
const GENERIC_RESEND_MESSAGE =
  'If a verification is pending, a new code has been sent.';
const RESET_GRANT_TTL_MS = 10 * 60 * 1000;

export interface AuthSessionResult extends IssuedSession {
  user: SafeUser;
}

@Injectable()
export class AuthService {
  private readonly clerkSecretKey: string;
  private readonly authorizedParties: string[] | undefined;

  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly passwordService: PasswordService,
    private readonly tokenService: TokenService,
    private readonly otpService: OtpService,
    private readonly sessionService: SessionService,
    private readonly emailService: EmailService,
    private readonly usersService: UsersService,
  ) {
    const secretKey = configService.get<string>('CLERK_SECRET_KEY');
    if (!secretKey) {
      throw new Error('CLERK_SECRET_KEY must be configured');
    }
    this.clerkSecretKey = secretKey;
    const frontendUrl = configService.get<string>('FRONTEND_URL');
    this.authorizedParties = frontendUrl ? [frontendUrl] : undefined;
  }

  async signup(dto: SignupDto): Promise<{ message: string; user: SafeUser }> {
    const email = dto.email.trim().toLowerCase();
    const name = dto.name.trim();

    const existing = await this.prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (existing) {
      throw new ConflictException('An account with this email already exists');
    }

    this.passwordService.assertStrongPassword(dto.password, email, name);
    const passwordHash = await this.passwordService.hash(dto.password);

    let created: { user: SafeUser; otpId: string; otp: string };
    try {
      created = await this.prisma.$transaction(async (tx) => {
        const user = await tx.user.create({
          data: { name, email, emailVerified: false },
          select: safeUserSelect,
        });
        await tx.authIdentity.create({
          data: {
            userId: user.id,
            provider: AuthProvider.PASSWORD,
            passwordHash,
          },
        });
        const issued = await this.otpService.issueOtp(tx, {
          userId: user.id,
          email,
          purpose: 'EMAIL_VERIFICATION',
        });
        if (!issued) {
          throw new ConflictException('An account with this email already exists');
        }
        return { user, otpId: issued.record.id, otp: issued.otp };
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        throw new ConflictException('An account with this email already exists');
      }
      throw error;
    }

    await this.sendOtpEmail(
      email,
      name,
      created.otp,
      created.otpId,
      'EMAIL_VERIFICATION',
    );

    return {
      message: 'Account created. Please verify your email.',
      user: created.user,
    };
  }

  async verifyEmail(dto: VerifyEmailDto): Promise<{
    message: string;
    user: SafeUser;
  }> {
    const email = dto.email.trim().toLowerCase();
    const result = await this.prisma.$transaction(async (tx) => {
      const otp = await this.otpService.verifyOtp(tx, {
        email,
        purpose: 'EMAIL_VERIFICATION',
        otp: dto.otp,
      });
      if (!otp.ok) {
        return { ok: false as const };
      }

      const found = await tx.user.findUnique({
        where: { email },
        select: safeUserSelect,
      });
      const identity = found
        ? await tx.authIdentity.findUnique({
            where: {
              userId_provider: {
                userId: found.id,
                provider: AuthProvider.PASSWORD,
              },
            },
          })
        : null;

      if (!found || !identity) {
        return { ok: false as const };
      }

      const verified = await tx.user.update({
        where: { id: found.id },
        data: { emailVerified: true },
        select: safeUserSelect,
      });
      await this.otpService.invalidateActive(tx, email, 'EMAIL_VERIFICATION');
      return { ok: true as const, user: verified };
    });

    if (!result.ok) {
      throw new BadRequestException(INVALID_OTP_MESSAGE);
    }

    return { message: 'Email verified successfully', user: result.user };
  }

  async resendOtp(dto: ResendOtpDto): Promise<{ message: string }> {
    const email = dto.email.trim().toLowerCase();
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: safeUserSelect,
    });
    const identity = user
      ? await this.prisma.authIdentity.findUnique({
          where: {
            userId_provider: {
              userId: user.id,
              provider: AuthProvider.PASSWORD,
            },
          },
        })
      : null;

    if (!user || !identity || !user.isActive || user.emailVerified) {
      return { message: GENERIC_RESEND_MESSAGE };
    }

    const issued = await this.prisma.$transaction((tx) =>
      this.otpService.issueOtp(tx, {
        userId: user.id,
        email,
        purpose: 'EMAIL_VERIFICATION',
        enforceCooldown: true,
      }),
    );

    if (issued) {
      await this.sendOtpEmail(
        email,
        user.name,
        issued.otp,
        issued.record.id,
        'EMAIL_VERIFICATION',
      );
    }

    return { message: GENERIC_RESEND_MESSAGE };
  }

  async login(dto: LoginDto): Promise<AuthSessionResult> {
    const email = dto.email.trim().toLowerCase();
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: {
        ...safeUserSelect,
        authIdentities: {
          where: { provider: AuthProvider.PASSWORD },
          select: { passwordHash: true },
        },
      },
    });

    const passwordHash = user?.authIdentities[0]?.passwordHash;
    if (!passwordHash) {
      await this.passwordService.verifyDummy(dto.password);
      throw new UnauthorizedException(GENERIC_LOGIN_ERROR);
    }

    const valid = await this.passwordService.verify(passwordHash, dto.password);
    if (!valid || !user.isActive || !user.emailVerified) {
      throw new UnauthorizedException(GENERIC_LOGIN_ERROR);
    }

    const session = await this.sessionService.createSession(user.id);
    return { ...session, user: this.toSafeUser(user) };
  }

  async forgotPassword(dto: ForgotPasswordDto): Promise<{ message: string }> {
    const email = dto.email.trim().toLowerCase();
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: safeUserSelect,
    });
    const identity = user
      ? await this.prisma.authIdentity.findUnique({
          where: {
            userId_provider: {
              userId: user.id,
              provider: AuthProvider.PASSWORD,
            },
          },
        })
      : null;

    if (user && identity && user.isActive && user.emailVerified) {
      const issued = await this.prisma.$transaction((tx) =>
        this.otpService.issueOtp(tx, {
          userId: user.id,
          email,
          purpose: 'PASSWORD_RESET',
          enforceCooldown: false,
        }),
      );

      if (issued) {
        await this.sendOtpEmail(
          email,
          user.name,
          issued.otp,
          issued.record.id,
          'PASSWORD_RESET',
        );
      }
    }

    return { message: GENERIC_FORGOT_PASSWORD_MESSAGE };
  }

  async verifyResetOtp(dto: VerifyResetOtpDto): Promise<{
    resetGrant: string;
    expiresAt: Date;
  }> {
    const email = dto.email.trim().toLowerCase();
    const result = await this.prisma.$transaction(async (tx) => {
      const otp = await this.otpService.verifyOtp(tx, {
        email,
        purpose: 'PASSWORD_RESET',
        otp: dto.otp,
      });
      if (!otp.ok) {
        return null;
      }

      const user = await tx.user.findUnique({
        where: { email },
        select: safeUserSelect,
      });
      const identity = user
        ? await tx.authIdentity.findUnique({
            where: {
              userId_provider: {
                userId: user.id,
                provider: AuthProvider.PASSWORD,
              },
            },
          })
        : null;

      if (!user || !identity || !user.isActive || !user.emailVerified) {
        return null;
      }

      const resetGrant = this.tokenService.generateSecureToken();
      const tokenHash = this.tokenService.hashSecretValue(
        resetGrant,
        'password-reset-grant',
      );
      const expiresAt = new Date(Date.now() + RESET_GRANT_TTL_MS);
      const now = new Date();

      await tx.passwordResetGrant.updateMany({
        where: { userId: user.id, consumedAt: null },
        data: { consumedAt: now },
      });
      await tx.passwordResetGrant.create({
        data: { userId: user.id, tokenHash, expiresAt },
      });

      return { resetGrant, expiresAt };
    });

    if (!result) {
      throw new BadRequestException(INVALID_OTP_MESSAGE);
    }
    return result;
  }

  async resetPassword(dto: ResetPasswordDto): Promise<{ message: string }> {
    this.passwordService.assertStrongPassword(dto.newPassword);
    const passwordHash = await this.passwordService.hash(dto.newPassword);
    const tokenHash = this.tokenService.hashSecretValue(
      dto.resetGrant,
      'password-reset-grant',
    );

    const outcome = await this.prisma.$transaction(async (tx) => {
      const now = new Date();
      const claimed = await tx.passwordResetGrant.updateMany({
        where: { tokenHash, consumedAt: null, expiresAt: { gt: now } },
        data: { consumedAt: now },
      });
      if (claimed.count === 0) {
        return { ok: false as const };
      }

      const grant = await tx.passwordResetGrant.findFirst({
        where: { tokenHash },
      });
      if (!grant) {
        return { ok: false as const };
      }

      const user = await tx.user.findUnique({
        where: { id: grant.userId },
        select: safeUserSelect,
      });
      const identity = await tx.authIdentity.findUnique({
        where: {
          userId_provider: {
            userId: grant.userId,
            provider: AuthProvider.PASSWORD,
          },
        },
      });

      if (!user || !identity || !user.isActive) {
        return { ok: false as const };
      }

      this.passwordService.assertStrongPassword(
        dto.newPassword,
        user.email,
        user.name,
      );

      await tx.authIdentity.update({
        where: { id: identity.id },
        data: { passwordHash },
      });
      await tx.refreshToken.updateMany({
        where: { userId: user.id, revokedAt: null },
        data: { revokedAt: now, revokedReason: 'PASSWORD_RESET' },
      });
      await this.otpService.invalidateActive(tx, user.email, 'PASSWORD_RESET');

      return { ok: true as const, user };
    });

    if (!outcome.ok) {
      throw new BadRequestException('Invalid or expired reset grant');
    }

    await this.emailService.send(
      outcome.user.email,
      passwordChangedTemplate({ name: outcome.user.name, reason: 'reset' }),
    );

    return {
      message: 'Password has been reset. Please sign in with your new password.',
    };
  }

  async refresh(rawRefreshToken: string): Promise<AuthSessionResult> {
    const result = await this.sessionService.rotate(rawRefreshToken);
    if (!result.ok) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    const user = await this.usersService.findSafeById(result.session.userId);
    if (!user || !user.isActive) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    return { ...result.session, user };
  }

  async logout(
    rawRefreshToken: string | null,
    sessionId: string | null,
  ): Promise<{ message: string }> {
    if (rawRefreshToken) {
      await this.sessionService.revokeSessionByToken(rawRefreshToken, 'LOGOUT');
    } else if (sessionId) {
      await this.sessionService.revokeFamily(sessionId, 'LOGOUT');
    }
    return { message: 'Logged out successfully' };
  }

  async logoutAll(userId: string): Promise<{ message: string }> {
    await this.sessionService.revokeAllForUser(userId, 'LOGOUT_ALL');
    return { message: 'Logged out from all devices' };
  }

  async changePassword(
    userId: string,
    sessionId: string | null,
    dto: ChangePasswordDto,
  ): Promise<{ message: string }> {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: safeUserSelect,
    });
    const identity = await this.prisma.authIdentity.findUnique({
      where: {
        userId_provider: { userId, provider: AuthProvider.PASSWORD },
      },
    });

    if (!user || !identity?.passwordHash) {
      throw new ForbiddenException(
        'Password authentication is not enabled for this account',
      );
    }

    if (!(await this.passwordService.verify(identity.passwordHash, dto.currentPassword))) {
      throw new UnauthorizedException('Current password is incorrect');
    }

    this.passwordService.assertStrongPassword(
      dto.newPassword,
      user.email,
      user.name,
    );
    if (await this.passwordService.verify(identity.passwordHash, dto.newPassword)) {
      throw new BadRequestException(
        'New password must be different from your current password',
      );
    }

    const passwordHash = await this.passwordService.hash(dto.newPassword);
    await this.prisma.$transaction(async (tx) => {
      await tx.authIdentity.update({
        where: { id: identity.id },
        data: { passwordHash },
      });
      await tx.refreshToken.updateMany({
        where: {
          userId,
          revokedAt: null,
          ...(sessionId ? { tokenFamilyId: { not: sessionId } } : {}),
        },
        data: { revokedAt: new Date(), revokedReason: 'PASSWORD_CHANGED' },
      });
    });

    await this.emailService.send(
      user.email,
      passwordChangedTemplate({ name: user.name, reason: 'change' }),
    );

    return { message: 'Password changed successfully' };
  }

  async me(userId: string): Promise<SafeUser & { authMethods: AuthProvider[] }> {
    const user = await this.usersService.findSafeById(userId);
    if (!user || !user.isActive) {
      throw new UnauthorizedException('Account is inactive');
    }
    const authMethods = await this.usersService.getAuthMethods(userId);
    return { ...user, authMethods };
  }

  /** Explicit linking step 1: prove ownership of the verified Clerk email via OTP. */
  async requestAccountLink(userId: string): Promise<{ message: string }> {
    const user = await this.usersService.findSafeById(userId);
    if (!user || !user.clerkId || !user.emailVerified || !user.isActive) {
      throw new ForbiddenException('A verified Clerk account is required');
    }

    const clerk = await this.usersService.getVerifiedClerkUser(user.clerkId);
    if (clerk.email !== user.email) {
      throw new ForbiddenException('Clerk email must match your account email');
    }

    const issued = await this.prisma.$transaction((tx) =>
      this.otpService.issueOtp(tx, {
        userId: user.id,
        email: user.email,
        purpose: 'ACCOUNT_LINK',
        enforceCooldown: true,
      }),
    );

    if (issued) {
      await this.sendOtpEmail(
        user.email,
        user.name,
        issued.otp,
        issued.record.id,
        'ACCOUNT_LINK',
      );
    }

    return {
      message: 'If your account is eligible, a verification code has been sent.',
    };
  }

  /** Explicit linking step 2: add a PASSWORD identity to the same internal User. */
  async linkPassword(
    userId: string,
    dto: LinkPasswordDto,
  ): Promise<{ message: string }> {
    const user = await this.usersService.findSafeById(userId);
    if (!user || !user.clerkId || !user.emailVerified || !user.isActive) {
      throw new ForbiddenException('A verified Clerk account is required');
    }

    const clerk = await this.usersService.getVerifiedClerkUser(user.clerkId);
    if (clerk.email !== user.email) {
      throw new ForbiddenException('Clerk email must match your account email');
    }

    this.passwordService.assertStrongPassword(dto.password, user.email, user.name);
    const passwordHash = await this.passwordService.hash(dto.password);

    const verified = await this.prisma.$transaction(async (tx) => {
      const otp = await this.otpService.verifyOtp(tx, {
        email: user.email,
        purpose: 'ACCOUNT_LINK',
        otp: dto.otp,
        userId: user.id,
      });
      if (!otp.ok) {
        return false;
      }

      await tx.authIdentity.upsert({
        where: {
          userId_provider: { userId, provider: AuthProvider.PASSWORD },
        },
        create: { userId, provider: AuthProvider.PASSWORD, passwordHash },
        update: { passwordHash },
      });
      await tx.user.update({
        where: { id: userId },
        data: { emailVerified: true },
      });
      await tx.refreshToken.updateMany({
        where: { userId, revokedAt: null },
        data: { revokedAt: new Date(), revokedReason: 'ACCOUNT_LINK' },
      });
      return true;
    });

    if (!verified) {
      throw new BadRequestException(INVALID_OTP_MESSAGE);
    }

    await this.emailService.send(
      user.email,
      passwordChangedTemplate({ name: user.name, reason: 'link' }),
    );

    return { message: 'Password authentication has been linked to your account' };
  }

  /** Explicit linking of a verified Clerk subject into a verified PASSWORD account. */
  async linkClerk(
    userId: string,
    clerkToken: string,
  ): Promise<{ message: string }> {
    const user = await this.usersService.findSafeById(userId);
    if (!user || !user.emailVerified || !user.isActive) {
      throw new ForbiddenException(
        'A verified password account is required to link Clerk',
      );
    }

    const methods = await this.usersService.getAuthMethods(userId);
    if (!methods.includes(AuthProvider.PASSWORD)) {
      throw new ForbiddenException(
        'A verified password account is required to link Clerk',
      );
    }

    let payload: { sub: string };
    try {
      payload = await verifyToken(clerkToken, {
        secretKey: this.clerkSecretKey,
        authorizedParties: this.authorizedParties,
      });
    } catch {
      throw new UnauthorizedException('Invalid or expired Clerk token');
    }

    const clerk = await this.usersService.getVerifiedClerkUser(payload.sub);
    if (clerk.email !== user.email) {
      throw new ForbiddenException(
        'Clerk email must match your verified account email',
      );
    }

    const existingIdentity = await this.prisma.authIdentity.findUnique({
      where: {
        provider_providerUserId: {
          provider: AuthProvider.CLERK,
          providerUserId: payload.sub,
        },
      },
      select: { userId: true },
    });
    if (existingIdentity && existingIdentity.userId !== userId) {
      throw new ConflictException('This Clerk account is already linked');
    }

    try {
      await this.prisma.$transaction(async (tx) => {
        await tx.authIdentity.upsert({
          where: { userId_provider: { userId, provider: AuthProvider.CLERK } },
          create: {
            userId,
            provider: AuthProvider.CLERK,
            providerUserId: payload.sub,
          },
          update: { providerUserId: payload.sub },
        });
        await tx.user.update({
          where: { id: userId },
          data: { clerkId: payload.sub },
        });
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        throw new ConflictException('This Clerk account is already linked');
      }
      throw error;
    }

    return { message: 'Clerk authentication has been linked to your account' };
  }

  private toSafeUser(user: SafeUser & { authIdentities?: unknown }): SafeUser {
    const { id, clerkId, name, email, emailVerified, isActive, createdAt, updatedAt } =
      user;
    return {
      id,
      clerkId,
      name,
      email,
      emailVerified,
      isActive,
      createdAt,
      updatedAt,
    };
  }

  private async sendOtpEmail(
    email: string,
    name: string,
    otp: string,
    otpId: string,
    purpose: EmailOtpPurpose,
  ): Promise<void> {
    const template =
      purpose === 'PASSWORD_RESET'
        ? passwordResetOtpTemplate({
            name,
            otp,
            expiresInMinutes: OtpService.TTL_MINUTES,
          })
        : verificationOtpTemplate({
            name,
            otp,
            expiresInMinutes: OtpService.TTL_MINUTES,
          });

    const sent = await this.emailService.send(email, template);
    if (!sent) {
      await this.otpService.markSendFailed(otpId);
    }
  }
}
