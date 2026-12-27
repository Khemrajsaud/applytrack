import type { AuthProvider } from '@prisma/client';
import type { Request } from 'express';

export type AuthMethod = Extract<AuthProvider, 'CLERK' | 'PASSWORD'>;

/** Shape attached by the existing ClerkAuthGuard (preserved unchanged). */
export interface ClerkAuthenticatedUser {
  clerkId: string;
  sessionId: string | null;
}

export interface ClerkAuthenticatedRequest extends Request {
  user: ClerkAuthenticatedUser;
}

/** Shape attached by UnifiedAuthGuard after resolving the internal user. */
export interface AuthenticatedUser {
  /** Internal application user ID (users.id). */
  userId: string;
  authMethod: AuthMethod;
  /** Clerk subject when authenticated via Clerk, otherwise null. */
  clerkId: string | null;
  /** Clerk session ID or refresh-token family ID. */
  sessionId: string | null;
}

export interface AuthenticatedRequest extends Request {
  user: AuthenticatedUser;
}
