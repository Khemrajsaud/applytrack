import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  UnauthorizedException,
} from '@nestjs/common';
import type { CookieRequest } from '../../src/auth/services/cookie.service';
import { createAuthHarness, createVerifiedUser } from '../utils/auth-test-harness';

describe('Hybrid auth flows', () => {
  it('signs up with a hashed password, requires OTP verification, and issues a session on login', async () => {
    const harness = await createAuthHarness();
    const signup = await harness.authService.signup({
      name: 'Jane Doe',
      email: '  Jane@Example.com ',
      password: 'Str0ng!Passphrase',
    });

    expect(signup.message).toMatch(/verify your email/i);
    expect(signup.user.email).toBe('jane@example.com');
    expect(signup.user.emailVerified).toBe(false);
    expect(signup.user).not.toHaveProperty('passwordHash');
    expect(harness.emailService.send).toHaveBeenCalledTimes(1);
    expect(harness.latestOtp()).toMatch(/^\d{6}$/);

    const otpRow = harness.prisma.emailOtp.findFirst();
    expect(otpRow?.otpHash).not.toContain(harness.latestOtp());
    expect(otpRow?.userId).toBe(signup.user.id);

    await expect(
      harness.authService.login({
        email: 'jane@example.com',
        password: 'Str0ng!Passphrase',
      }),
    ).rejects.toThrow(UnauthorizedException);
    await expect(
      harness.authService.signup({
        name: 'Duplicate',
        email: 'jane@example.com',
        password: 'Str0ng!Passphrase',
      }),
    ).rejects.toThrow(ConflictException);

    const verified = await harness.authService.verifyEmail({
      email: 'jane@example.com',
      otp: harness.latestOtp(),
    });
    expect(verified.user.emailVerified).toBe(true);

    const login = await harness.authService.login({
      email: 'jane@example.com',
      password: 'Str0ng!Passphrase',
    });
    expect(login.accessToken).toBeTruthy();
    expect(login.refreshToken).toBeTruthy();
    expect(login.csrfToken).toBeTruthy();
    expect(login.user.id).toBe(signup.user.id);
    expect(harness.prisma.refreshToken.findMany()).toHaveLength(1);
    expect(harness.prisma.refreshToken.findFirst()?.tokenHash).not.toBe(
      login.refreshToken,
    );
  });

  it('returns a generic login error for unknown emails, wrong passwords and Clerk-only accounts', async () => {
    const harness = await createAuthHarness();
    await expect(
      harness.authService.login({
        email: 'missing@example.com',
        password: 'Str0ng!Passphrase',
      }),
    ).rejects.toThrow('Invalid email or password');

    await createVerifiedUser(harness);
    await expect(
      harness.authService.login({
        email: 'jane@example.com',
        password: 'Wr0ng!Passphrase',
      }),
    ).rejects.toThrow('Invalid email or password');

    harness.prisma.user.create({
      data: {
        id: 'clerk-only-user',
        clerkId: 'user_clerk_only',
        name: 'Clerk Only',
        email: 'clerk@example.com',
        emailVerified: true,
      },
    });
    await expect(
      harness.authService.login({
        email: 'clerk@example.com',
        password: 'Str0ng!Passphrase',
      }),
    ).rejects.toThrow('Invalid email or password');
  });

  it('enforces OTP expiry, 5-attempt cap, 60s resend cooldown, invalidation and single-use', async () => {
    const harness = await createAuthHarness();
    await harness.authService.signup({
      name: 'Jane Doe',
      email: 'jane@example.com',
      password: 'Str0ng!Passphrase',
    });

    const originalOtp = harness.latestOtp();
    const otpRow = harness.prisma.emailOtp.findFirst()!;

    // 5 wrong attempts exhaust the OTP.
    const wrong = originalOtp === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) {
      await expect(
        harness.authService.verifyEmail({
          email: 'jane@example.com',
          otp: wrong,
        }),
      ).rejects.toThrow(BadRequestException);
    }
    expect(harness.prisma.emailOtp.findUnique({ where: { id: otpRow.id } })?.attempts).toBe(5);
    await expect(
      harness.authService.verifyEmail({ email: 'jane@example.com', otp: originalOtp }),
    ).rejects.toThrow('Invalid or expired code');

    // Expired OTP cannot be used.
    harness.prisma.emailOtp.updateMany({
      data: { expiresAt: new Date(Date.now() - 1000), attempts: 0 },
    });
    await expect(
      harness.authService.verifyEmail({ email: 'jane@example.com', otp: originalOtp }),
    ).rejects.toThrow('Invalid or expired code');

    // Resend cooldown rejects within 60s.
    harness.prisma.emailOtp.updateMany({
      data: { expiresAt: new Date(Date.now() + 60_000), lastSentAt: new Date() },
    });
    await expect(
      harness.authService.resendOtp({ email: 'jane@example.com' }),
    ).rejects.toThrow(/wait before requesting/);

    // After cooldown, resend invalidates previous OTPs and sends a single new code.
    harness.prisma.emailOtp.updateMany({
      data: { lastSentAt: new Date(Date.now() - 61_000) },
    });
    const sendsBefore = harness.emailService.send.mock.calls.length;
    await harness.authService.resendOtp({ email: 'jane@example.com' });
    expect(harness.emailService.send.mock.calls.length).toBe(sendsBefore + 1);

    const newOtp = harness.latestOtp();
    await harness.authService.verifyEmail({ email: 'jane@example.com', otp: newOtp });
    await expect(
      harness.authService.verifyEmail({ email: 'jane@example.com', otp: newOtp }),
    ).rejects.toThrow('Invalid or expired code');
  });

  it('does not send duplicate emails on repeated forgot-password requests within cooldown', async () => {
    const harness = await createAuthHarness();
    await createVerifiedUser(harness);
    await harness.authService.forgotPassword({ email: 'jane@example.com' });
    const firstOtp = harness.latestOtp();
    const sendsAfterFirst = harness.emailService.send.mock.calls.length;

    const response = await harness.authService.forgotPassword({
      email: 'jane@example.com',
    });
    expect(response.message).toMatch(/If an account exists/);
    expect(harness.emailService.send.mock.calls.length).toBe(sendsAfterFirst);

    await expect(
      harness.authService.verifyResetOtp({ email: 'jane@example.com', otp: firstOtp }),
    ).resolves.toHaveProperty('resetGrant');

    harness.prisma.emailOtp.updateMany({
      data: { lastSentAt: new Date(Date.now() - 61_000) },
    });
    await harness.authService.forgotPassword({ email: 'jane@example.com' });
    expect(harness.emailService.send.mock.calls.length).toBe(sendsAfterFirst + 1);
    expect(harness.latestOtp()).not.toBe(firstOtp);
  });

  it('completes password reset with a single-use grant and revokes active sessions', async () => {
    const harness = await createAuthHarness();
    const { userId, refreshToken } = await createVerifiedUser(harness);

    await harness.authService.forgotPassword({ email: 'jane@example.com' });
    const { resetGrant } = await harness.authService.verifyResetOtp({
      email: 'jane@example.com',
      otp: harness.latestOtp(),
    });

    expect(resetGrant.length).toBeGreaterThanOrEqual(32);
    expect(harness.prisma.passwordResetGrant.findFirst()?.tokenHash).not.toBe(resetGrant);

    await harness.authService.resetPassword({
      resetGrant,
      newPassword: 'Br4nd!NewPassphrase',
    });
    await expect(
      harness.authService.resetPassword({
        resetGrant,
        newPassword: 'An0ther!Passphrase',
      }),
    ).rejects.toThrow('Invalid or expired reset grant');

    expect(
      harness.prisma.refreshToken.findMany({ where: { userId, revokedAt: null } }),
    ).toHaveLength(0);
    await expect(
      harness.authService.refresh(refreshToken),
    ).rejects.toThrow(UnauthorizedException);

    const login = await harness.authService.login({
      email: 'jane@example.com',
      password: 'Br4nd!NewPassphrase',
    });
    expect(login.user.id).toBe(userId);
  });

  it('rotates refresh tokens, detects reuse and revokes the whole token family', async () => {
    const harness = await createAuthHarness();
    const { refreshToken } = await createVerifiedUser(harness);

    const first = await harness.authService.refresh(refreshToken);
    const second = await harness.authService.refresh(first.refreshToken);

    expect(second.accessToken).toBeTruthy();
    expect(second.refreshToken).not.toBe(first.refreshToken);

    // Replaying the already-rotated token revokes the active member of the family.
    await expect(harness.authService.refresh(first.refreshToken)).rejects.toThrow(
      UnauthorizedException,
    );
    await expect(harness.authService.refresh(second.refreshToken)).rejects.toThrow(
      UnauthorizedException,
    );

    const revoked = harness.prisma.refreshToken.findMany({
      where: { revokedReason: 'REUSE_DETECTED' },
    });
    expect(revoked.length).toBeGreaterThan(0);
  });

  it('changes password with current-password check and keeps the current session alive', async () => {
    const harness = await createAuthHarness();
    const { userId, refreshToken, accessToken } = await createVerifiedUser(harness);
    const otherSession = await harness.authService.login({
      email: 'jane@example.com',
      password: 'Str0ng!Passphrase',
    });
    const sid = (await harness.tokenService.verifyAccessToken(accessToken)).sid;

    await expect(
      harness.authService.changePassword(userId, sid, {
        currentPassword: 'Wr0ng!Passphrase',
        newPassword: 'Upd4ted!Passphrase',
      }),
    ).rejects.toThrow('Current password is incorrect');

    await harness.authService.changePassword(userId, sid, {
      currentPassword: 'Str0ng!Passphrase',
      newPassword: 'Upd4ted!Passphrase',
    });

    expect(harness.emailService.send).toHaveBeenCalled();
    await expect(harness.authService.refresh(otherSession.refreshToken)).rejects.toThrow(
      UnauthorizedException,
    );
    const stillActive = await harness.authService.refresh(refreshToken);
    expect(stillActive.user.id).toBe(userId);

    const newLogin = await harness.authService.login({
      email: 'jane@example.com',
      password: 'Upd4ted!Passphrase',
    });
    expect(newLogin.user.id).toBe(userId);
  });

  it('logs out a single session or every session', async () => {
    const harness = await createAuthHarness();
    const { userId, refreshToken, accessToken } = await createVerifiedUser(harness);
    const second = await harness.authService.login({
      email: 'jane@example.com',
      password: 'Str0ng!Passphrase',
    });
    const sid = await harness.tokenService.verifyAccessToken(accessToken).then((p) => p.sid);

    await harness.authService.logout(refreshToken, sid);
    await expect(harness.authService.refresh(refreshToken)).rejects.toThrow(
      UnauthorizedException,
    );
    const stillValid = await harness.authService.refresh(second.refreshToken);
    expect(stillValid.user.id).toBe(userId);

    await harness.authService.logoutAll(userId);
    await expect(harness.authService.refresh(stillValid.refreshToken)).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('requires a CSRF header matching the double-submit cookie when a refresh cookie is present', async () => {
    const harness = await createAuthHarness();
    const request = {
      cookies: {
        applytrack_refresh: 'refresh-value',
        applytrack_csrf: 'csrf-cookie-value',
      },
      headers: {},
    } as unknown as CookieRequest;

    expect(() => harness.cookieService.assertCsrf(request)).toThrow(ForbiddenException);

    const requestWithHeader = {
      cookies: request.cookies,
      headers: { 'x-csrf-token': 'csrf-cookie-value' },
    } as unknown as CookieRequest;
    expect(() => harness.cookieService.assertCsrf(requestWithHeader)).not.toThrow();
    expect(harness.cookieService.getRefreshToken(requestWithHeader)).toBe('refresh-value');
    expect(
      harness.cookieService.getRefreshToken(
        { cookies: {}, headers: {} } as unknown as CookieRequest,
        'body-token',
      ),
    ).toBe('body-token');
  });

  it('returns accurate profile and auth methods from me()', async () => {
    const harness = await createAuthHarness();
    const { userId } = await createVerifiedUser(harness);
    const profile = await harness.authService.me(userId);

    expect(profile.id).toBe(userId);
    expect(profile.authMethods).toEqual(['PASSWORD']);
    expect(profile).not.toHaveProperty('passwordHash');
  });
});
