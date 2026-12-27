import {
  ConflictException,
  Injectable,
  InternalServerErrorException,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createClerkClient, type EmailAddress, type User as ClerkUser } from '@clerk/backend';
import { AuthProvider, Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';

export const safeUserSelect = {
  id: true,
  clerkId: true,
  name: true,
  email: true,
  emailVerified: true,
  isActive: true,
  createdAt: true,
  updatedAt: true,
} as const;

export type SafeUser = {
  id: string;
  clerkId: string | null;
  name: string;
  email: string;
  emailVerified: boolean;
  isActive: boolean;
  createdAt: Date;
  updatedAt: Date;
};

@Injectable()
export class UsersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
  ) {}

  /**
   * Resolves a verified Clerk subject to the internal application user.
   * Existing Clerk users are backfilled with an AuthIdentity; email-based
   * auto-merging is intentionally forbidden.
   */
  async findOrCreateByClerkId(clerkId: string): Promise<SafeUser> {
    const identity = await this.prisma.authIdentity.findUnique({
      where: {
        provider_providerUserId: {
          provider: AuthProvider.CLERK,
          providerUserId: clerkId,
        },
      },
      include: { user: { select: safeUserSelect } },
    });

    if (identity) {
      if (!identity.user.isActive) {
        throw new UnauthorizedException('Account is inactive');
      }
      return identity.user;
    }

    // Legacy Clerk users created before AuthIdentity existed.
    const legacyUser = await this.prisma.user.findUnique({
      where: { clerkId },
      select: safeUserSelect,
    });

    if (legacyUser) {
      await this.prisma.authIdentity.upsert({
        where: {
          provider_providerUserId: {
            provider: AuthProvider.CLERK,
            providerUserId: clerkId,
          },
        },
        create: {
          userId: legacyUser.id,
          provider: AuthProvider.CLERK,
          providerUserId: clerkId,
        },
        update: {},
      });

      if (!legacyUser.isActive) {
        throw new UnauthorizedException('Account is inactive');
      }
      return legacyUser;
    }

    const clerkUser = await this.fetchClerkUser(clerkId);
    const primaryEmail = this.getPrimaryEmail(clerkUser);
    if (!primaryEmail || !this.isClerkEmailVerified(primaryEmail)) {
      throw new UnauthorizedException('Clerk email must be verified');
    }

    const email = primaryEmail.emailAddress.toLowerCase().trim();
    const name = this.getDisplayName(clerkUser, email);

    const existingByEmail = await this.prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });

    if (existingByEmail) {
      throw new ConflictException(
        'An account with this email already exists. Sign in with your password and link your Clerk account.',
      );
    }

    try {
      return await this.prisma.$transaction(async (tx) => {
        const user = await tx.user.create({
          data: { clerkId, email, name, emailVerified: true },
          select: safeUserSelect,
        });
        await tx.authIdentity.create({
          data: {
            userId: user.id,
            provider: AuthProvider.CLERK,
            providerUserId: clerkId,
          },
        });
        return user;
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        const raced = await this.prisma.user.findUnique({
          where: { clerkId },
          select: safeUserSelect,
        });
        if (raced) {
          return raced;
        }
        throw new ConflictException(
          'An account with this email already exists. Sign in with your password and link your Clerk account.',
        );
      }
      throw error;
    }
  }

  async findSafeById(id: string): Promise<SafeUser | null> {
    return this.prisma.user.findUnique({
      where: { id },
      select: safeUserSelect,
    });
  }

  async getAuthMethods(userId: string): Promise<AuthProvider[]> {
    const identities = await this.prisma.authIdentity.findMany({
      where: { userId },
      select: { provider: true },
      orderBy: { provider: 'asc' },
    });
    return identities.map((identity) => identity.provider);
  }

  async findById(id: string): Promise<SafeUser> {
    const user = await this.findSafeById(id);
    if (!user) {
      throw new NotFoundException('User not found');
    }
    return user;
  }

  async getVerifiedClerkUser(clerkId: string): Promise<{
    clerkUser: ClerkUser;
    email: string;
    name: string;
  }> {
    const clerkUser = await this.fetchClerkUser(clerkId);
    const primaryEmail = this.getPrimaryEmail(clerkUser);
    if (!primaryEmail || !this.isClerkEmailVerified(primaryEmail)) {
      throw new UnauthorizedException('Clerk email must be verified');
    }
    const email = primaryEmail.emailAddress.toLowerCase().trim();
    return { clerkUser, email, name: this.getDisplayName(clerkUser, email) };
  }

  private async fetchClerkUser(clerkId: string): Promise<ClerkUser> {
    const secretKey = this.configService.get<string>('CLERK_SECRET_KEY');
    if (!secretKey) {
      throw new InternalServerErrorException(
        'Authentication is not configured',
      );
    }

    const clerkClient = createClerkClient({ secretKey });

    try {
      return await clerkClient.users.getUser(clerkId);
    } catch (error) {
      const status = (error as { status?: unknown }).status;
      if (status === 404) {
        throw new UnauthorizedException('Clerk user not found');
      }
      throw error;
    }
  }

  private getPrimaryEmail(clerkUser: ClerkUser): EmailAddress | undefined {
    return (
      clerkUser.emailAddresses.find(
        (emailAddress) => emailAddress.id === clerkUser.primaryEmailAddressId,
      ) ?? clerkUser.emailAddresses[0]
    );
  }

  private isClerkEmailVerified(emailAddress: EmailAddress | undefined): boolean {
    return emailAddress?.verification?.status === 'verified';
  }

  private getDisplayName(clerkUser: ClerkUser, email: string): string {
    const fullName = [clerkUser.firstName, clerkUser.lastName]
      .filter(Boolean)
      .join(' ')
      .trim();

    if (fullName) {
      return fullName;
    }

    return clerkUser.username ?? email.split('@')[0];
  }
}
