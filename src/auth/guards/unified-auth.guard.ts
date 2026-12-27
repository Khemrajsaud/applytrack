import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { verifyToken } from '@clerk/backend';
import { UsersService } from '../../users/users.service';
import {
  ACCESS_TOKEN_ISSUER,
  TokenService,
} from '../services/token.service';
import type { AuthenticatedRequest } from '../interfaces/authenticated-request.interface';

/**
 * Accepts either a Clerk-issued token or an ApplyTrack-issued access token.
 * The unverified `iss` claim is used only to route the token to its own
 * trusted verifier; each verifier checks signature, issuer, audience and expiry.
 */
@Injectable()
export class UnifiedAuthGuard implements CanActivate {
  private readonly clerkSecretKey: string;
  private readonly authorizedParties: string[] | undefined;

  constructor(
    private readonly configService: ConfigService,
    private readonly tokenService: TokenService,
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

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const authorization = request.headers.authorization;
    const parts = authorization?.split(' ') ?? [];

    if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) {
      throw new UnauthorizedException('Missing or malformed Authorization header');
    }

    const token = parts[1];
    const issuer = this.tokenService.decodeIssuer(token);

    if (issuer === ACCESS_TOKEN_ISSUER) {
      const payload = await this.tokenService.verifyAccessToken(token);
      const user = await this.usersService.findSafeById(payload.sub);
      if (!user || !user.isActive) {
        throw new UnauthorizedException('Invalid or expired token');
      }
      const methods = await this.usersService.getAuthMethods(user.id);
      if (!methods.includes('PASSWORD')) {
        throw new UnauthorizedException('Invalid or expired token');
      }

      request.user = {
        userId: user.id,
        authMethod: 'PASSWORD',
        clerkId: null,
        sessionId: payload.sid,
      };
      return true;
    }

    let clerkPayload: { sub: string; sid?: string };
    try {
      clerkPayload = await verifyToken(token, {
        secretKey: this.clerkSecretKey,
        authorizedParties: this.authorizedParties,
      });
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }

    const user = await this.usersService.findOrCreateByClerkId(clerkPayload.sub);
    request.user = {
      userId: user.id,
      authMethod: 'CLERK',
      clerkId: clerkPayload.sub,
      sessionId: clerkPayload.sid ?? null,
    };
    return true;
  }
}
