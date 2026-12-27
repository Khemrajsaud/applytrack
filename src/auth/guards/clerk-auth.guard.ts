import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { verifyToken } from '@clerk/backend';
import type { ClerkAuthenticatedRequest } from '../interfaces/authenticated-request.interface';

@Injectable()
export class ClerkAuthGuard implements CanActivate {
  private readonly clerkSecretKey: string;
  private readonly authorizedParties: string[] | undefined;

  constructor(private readonly configService: ConfigService) {
    const secretKey = configService.get<string>('CLERK_SECRET_KEY');
    if (!secretKey) {
      throw new Error('CLERK_SECRET_KEY must be configured');
    }

    this.clerkSecretKey = secretKey;
    const frontendUrl = configService.get<string>('FRONTEND_URL');
    this.authorizedParties = frontendUrl ? [frontendUrl] : undefined;
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<ClerkAuthenticatedRequest>();
    const authorization = request.headers.authorization;
    const parts = authorization?.split(' ') ?? [];

    if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) {
      throw new UnauthorizedException(
        'Missing or malformed Authorization header',
      );
    }

    try {
      const payload = await verifyToken(parts[1], {
        secretKey: this.clerkSecretKey,
        authorizedParties: this.authorizedParties,
      });

      request.user = {
        clerkId: payload.sub,
        sessionId: payload.sid ?? null,
      };
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }

    return true;
  }
}
