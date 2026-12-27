import { UnauthorizedException } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { ExecutionContext } from '@nestjs/common';
import { ClerkAuthGuard } from './clerk-auth.guard';

let mockVerifyToken: jest.Mock;
const requestMutations: Map<string, Record<string, unknown>> = new Map();

jest.mock('@clerk/backend', () => ({
  get verifyToken() {
    return (...args: unknown[]) => mockVerifyToken(...args);
  },
}));

describe('ClerkAuthGuard', () => {
  let guard: ClerkAuthGuard;

  const createMockExecutionContext = (
    authorization: string | undefined,
    mutationKey: string,
  ): ExecutionContext => {
    const request = {
      headers: {
        authorization,
      },
    };

    requestMutations.set(mutationKey, request);

    return {
      switchToHttp: () => ({
        getRequest: () => request,
      }),
    } as ExecutionContext;
  };

  beforeEach(async () => {
    jest.clearAllMocks();
    requestMutations.clear();

    mockVerifyToken = jest.fn();

    const mockConfigService = {
      get: jest.fn((key: string) => {
        if (key === 'CLERK_SECRET_KEY') {
          return 'sk_test_mock';
        }
        if (key === 'FRONTEND_URL') {
          return 'http://localhost:3000';
        }
        return undefined;
      }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ClerkAuthGuard,
        {
          provide: ConfigService,
          useValue: mockConfigService,
        },
      ],
    }).compile();

    guard = module.get<ClerkAuthGuard>(ClerkAuthGuard);
  });

  const mutationKey = 'test-request';

  it('throws 401 when Authorization header is missing', async () => {
    const context = createMockExecutionContext(undefined, mutationKey);
    await expect(guard.canActivate(context)).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('throws 401 when Authorization header has no Bearer prefix', async () => {
    const context = createMockExecutionContext('Token abc123', mutationKey);
    await expect(guard.canActivate(context)).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('throws 401 when Authorization header is malformed', async () => {
    const context = createMockExecutionContext('Bearer', mutationKey);
    await expect(guard.canActivate(context)).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('throws 401 when verifyToken rejects', async () => {
    mockVerifyToken.mockRejectedValueOnce(new Error('Invalid token'));

    const context = createMockExecutionContext(
      'Bearer some.token.here',
      mutationKey,
    );
    await expect(guard.canActivate(context)).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('attaches user with clerkId and sessionId when token is valid', async () => {
    const mockPayload = {
      sub: 'user_123',
      sid: 'sess_456',
    };
    mockVerifyToken.mockResolvedValueOnce(mockPayload);

    const context = createMockExecutionContext(
      'Bearer valid.token.here',
      mutationKey,
    );
    await expect(guard.canActivate(context)).resolves.toBe(true);

    const request = requestMutations.get(mutationKey);
    expect(request?.user).toEqual({
      clerkId: 'user_123',
      sessionId: 'sess_456',
    });
  });

  it('attaches user with null sessionId when token lacks sid claim', async () => {
    const mockPayload = {
      sub: 'user_789',
    };
    mockVerifyToken.mockResolvedValueOnce(mockPayload);

    const context = createMockExecutionContext(
      'Bearer valid.token.here',
      mutationKey,
    );
    await expect(guard.canActivate(context)).resolves.toBe(true);

    const request = requestMutations.get(mutationKey);
    expect(request?.user).toEqual({
      clerkId: 'user_789',
      sessionId: null,
    });
  });
});
