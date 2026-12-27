import {
  ConflictException,
  ExecutionContext,
  UnauthorizedException,
} from '@nestjs/common';
import { AuthProvider } from '@prisma/client';
import { createAuthHarness, createVerifiedUser } from '../utils/auth-test-harness';

let mockVerifyToken: jest.Mock;
let mockGetUser: jest.Mock;

jest.mock('@clerk/backend', () => ({
  get verifyToken() {
    return (...args: unknown[]) => mockVerifyToken(...args);
  },
  get createClerkClient() {
    return () => ({ users: { getUser: (...args: unknown[]) => mockGetUser(...args) } });
  },
}));

function clerkContext(token: string): ExecutionContext {
  const request = { headers: { authorization: `Bearer ${token}` } };
  return {
    switchToHttp: () => ({ getRequest: () => request }),
  } as ExecutionContext;
}

function clerkUserPayload(sub: string, email: string, verified = true) {
  return {
    id: sub,
    primaryEmailAddressId: 'email_1',
    emailAddresses: [
      {
        id: 'email_1',
        emailAddress: email,
        verification: { status: verified ? 'verified' : 'unverified' },
      },
    ],
    firstName: 'Clerk',
    lastName: 'User',
    username: 'clerkuser',
  };
}

describe('Unified identity and explicit account linking', () => {
  beforeEach(() => {
    mockVerifyToken = jest.fn();
    mockGetUser = jest.fn();
  });

  it('routes app JWTs to the app verifier and Clerk JWTs to Clerk', async () => {
    jest.setTimeout(30000);
    const harness = await createAuthHarness();
    const { userId, accessToken } = await createVerifiedUser(harness);

    const request: Record<string, unknown> = { headers: { authorization: `Bearer ${accessToken}` } };
    await expect(
      harness.unifiedGuard.canActivate({ switchToHttp: () => ({ getRequest: () => request }) } as ExecutionContext),
    ).resolves.toBe(true);
    expect(request.user).toMatchObject({ userId, authMethod: 'PASSWORD', clerkId: null });
    expect(mockVerifyToken).not.toHaveBeenCalled();

    // Reject forged app JWT with applytrack issuer.
    const { JwtService } = await import('@nestjs/jwt');
    const jwt = new JwtService();
    const forged = await jwt.signAsync(
      { sub: userId, authMethod: 'PASSWORD', sid: null, typ: 'access' },
      { secret: 'wrong-secret', issuer: 'applytrack', audience: 'applytrack-api' },
    );
    await expect(harness.unifiedGuard.canActivate(clerkContext(forged))).rejects.toThrow(
      UnauthorizedException,
    );
    expect(mockVerifyToken).not.toHaveBeenCalled();

    // Clerk JWT uses the untouched Clerk verifier.
    mockVerifyToken.mockResolvedValueOnce({ sub: 'user_clerk_1', sid: 'sess_clerk_1' });
    mockGetUser.mockResolvedValueOnce(clerkUserPayload('user_clerk_1', 'clerk@example.com'));
    const clerkRequest: Record<string, unknown> = {
      headers: { authorization: 'Bearer clerk.jwt.token' },
    };
    await expect(
      harness.unifiedGuard.canActivate({
        switchToHttp: () => ({ getRequest: () => clerkRequest }),
      } as ExecutionContext),
    ).resolves.toBe(true);
    expect(mockVerifyToken).toHaveBeenCalledTimes(1);
    expect(clerkRequest.user).toMatchObject({
      authMethod: 'CLERK',
      clerkId: 'user_clerk_1',
      sessionId: 'sess_clerk_1',
    });
    expect(harness.prisma.user.findMany()).toHaveLength(2);
  });

  it('rejects app tokens for inactive users or accounts without a PASSWORD identity', async () => {
    const harness = await createAuthHarness();
    const { userId, accessToken } = await createVerifiedUser(harness);

    await harness.prisma.authIdentity.deleteMany({ where: { userId } });
    await expect(harness.unifiedGuard.canActivate(clerkContext(accessToken))).rejects.toThrow(
      UnauthorizedException,
    );

    harness.prisma.authIdentity.create({
      data: { userId, provider: AuthProvider.PASSWORD, passwordHash: 'hash' },
    });
    harness.prisma.user.update({ where: { id: userId }, data: { isActive: false } });
    await expect(harness.unifiedGuard.canActivate(clerkContext(accessToken))).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('never auto-merges a Clerk user into an existing password account by email', async () => {
    const harness = await createAuthHarness();
    await createVerifiedUser(harness);

    mockGetUser.mockResolvedValue(clerkUserPayload('user_clerk_2', 'jane@example.com'));
    await expect(
      harness.usersService.findOrCreateByClerkId('user_clerk_2'),
    ).rejects.toThrow(ConflictException);

    // Password user remains the only record for that email.
    expect(harness.prisma.user.findMany({ where: { email: 'jane@example.com' } })).toHaveLength(1);
    expect(
      harness.prisma.authIdentity.findMany({
        where: { provider: AuthProvider.CLERK, providerUserId: 'user_clerk_2' },
      }),
    ).toHaveLength(0);
  });

  it('requires a verified Clerk email and backfills legacy Clerk users', async () => {
    const harness = await createAuthHarness();
    mockGetUser.mockResolvedValueOnce(
      clerkUserPayload('user_clerk_unverified', 'new@example.com', false),
    );
    await expect(
      harness.usersService.findOrCreateByClerkId('user_clerk_unverified'),
    ).rejects.toThrow(UnauthorizedException);

    const legacy = harness.prisma.user.create({
      data: {
        clerkId: 'user_clerk_legacy',
        name: 'Legacy Clerk',
        email: 'legacy@example.com',
        emailVerified: true,
      },
    });
    const resolved = await harness.usersService.findOrCreateByClerkId('user_clerk_legacy');
    expect(resolved.id).toBe(legacy.id);
    expect(mockGetUser).toHaveBeenCalledTimes(1); // No Clerk API call for legacy user.
    expect(
      harness.prisma.authIdentity.findMany({
        where: { userId: resolved.id, provider: AuthProvider.CLERK },
      }),
    ).toHaveLength(1);
  });

  it('links password auth to an existing verified Clerk account without creating a duplicate user', async () => {
    const harness = await createAuthHarness();
    mockGetUser.mockResolvedValue(clerkUserPayload('user_clerk_owner', 'owner@example.com'));
    const clerkUser = await harness.usersService.findOrCreateByClerkId('user_clerk_owner');

    await expect(
      harness.authService.requestAccountLink(clerkUser.id),
    ).resolves.toMatchObject({ message: expect.stringMatching(/verification code/) });
    expect(harness.latestOtp()).toMatch(/^\d{6}$/);

    await harness.authService.linkPassword(clerkUser.id, {
      otp: harness.latestOtp(),
      password: 'Str0ng!Passphrase',
    });

    expect(harness.prisma.user.findMany()).toHaveLength(1);
    expect(await harness.usersService.getAuthMethods(clerkUser.id)).toEqual([
      'CLERK',
      'PASSWORD',
    ]);

    const login = await harness.authService.login({
      email: 'owner@example.com',
      password: 'Str0ng!Passphrase',
    });
    expect(login.user.id).toBe(clerkUser.id);
  });

  it('links a verified Clerk identity into a verified password account only when emails match', async () => {
    const harness = await createAuthHarness();
    const { userId } = await createVerifiedUser(harness);

    mockVerifyToken.mockResolvedValue({ sub: 'user_clerk_link' });
    mockGetUser.mockResolvedValue(clerkUserPayload('user_clerk_link', 'other@example.com'));
    await expect(
      harness.authService.linkClerk(userId, 'clerk.jwt.token'),
    ).rejects.toThrow(/must match/);

    mockGetUser.mockResolvedValue(clerkUserPayload('user_clerk_link', 'jane@example.com'));
    await harness.authService.linkClerk(userId, 'clerk.jwt.token');
    expect((await harness.usersService.findSafeById(userId))?.clerkId).toBe('user_clerk_link');
    expect(await harness.usersService.getAuthMethods(userId)).toEqual(['CLERK', 'PASSWORD']);
    expect(harness.prisma.user.findMany()).toHaveLength(1);
  });

  it('rejects account linking for unverified or inactive accounts', async () => {
    const harness = await createAuthHarness();
    mockGetUser.mockResolvedValue(clerkUserPayload('user_clerk_owner', 'owner@example.com'));
    const clerkUser = await harness.usersService.findOrCreateByClerkId('user_clerk_owner');

    harness.prisma.user.update({
      where: { id: clerkUser.id },
      data: { emailVerified: false },
    });
    await expect(harness.authService.requestAccountLink(clerkUser.id)).rejects.toThrow(
      /verified Clerk account/,
    );

    harness.prisma.user.update({
      where: { id: clerkUser.id },
      data: { emailVerified: true, isActive: false },
    });
    await expect(harness.authService.requestAccountLink(clerkUser.id)).rejects.toThrow(
      /verified Clerk account/,
    );
  });
});
