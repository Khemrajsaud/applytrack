import { Global, Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { JwtModule } from '@nestjs/jwt';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { PrismaService } from '../prisma/prisma.service';
import { UsersModule } from '../users/users.module';
import { PrismaThrottlerStorage } from '../common/storage/prisma-throttler.storage';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { UnifiedAuthGuard } from './guards/unified-auth.guard';
import { CookieService } from './services/cookie.service';
import { OtpService } from './services/otp.service';
import { PasswordService } from './services/password.service';
import { SessionService } from './services/session.service';
import { TokenService } from './services/token.service';

@Global()
@Module({
  imports: [
    UsersModule,
    JwtModule.register({}),
    ThrottlerModule.forRootAsync({
      inject: [PrismaService],
      useFactory: (prisma: PrismaService) => ({
        throttlers: [
          {
            name: 'default',
            limit: 60,
            ttl: 60_000,
          },
        ],
        storage: new PrismaThrottlerStorage(prisma),
      }),
    }),
  ],
  controllers: [AuthController],
  providers: [
    AuthService,
    PasswordService,
    TokenService,
    OtpService,
    SessionService,
    CookieService,
    UnifiedAuthGuard,
    { provide: APP_GUARD, useClass: ThrottlerGuard },
  ],
  exports: [
    AuthService,
    UnifiedAuthGuard,
    TokenService,
    CookieService,
    PasswordService,
    OtpService,
    SessionService,
  ],
})
export class AuthModule {}
