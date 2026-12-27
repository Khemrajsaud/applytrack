import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import {
  ApiBearerAuth,
  ApiOperation,
  ApiTags,
} from '@nestjs/swagger';
import type { Response } from 'express';
import { CurrentUser } from './decorators/current-user.decorator';
import { ChangePasswordDto } from './dto/change-password.dto';
import { ForgotPasswordDto } from './dto/forgot-password.dto';
import { LinkPasswordDto } from './dto/link-password.dto';
import { LoginDto } from './dto/login.dto';
import { RefreshDto } from './dto/refresh.dto';
import { ResendOtpDto } from './dto/resend-otp.dto';
import { ResetPasswordDto } from './dto/reset-password.dto';
import { SignupDto } from './dto/signup.dto';
import { VerifyEmailDto } from './dto/verify-email.dto';
import { VerifyResetOtpDto } from './dto/verify-reset-otp.dto';
import { UnifiedAuthGuard } from './guards/unified-auth.guard';
import type { AuthenticatedUser } from './interfaces/authenticated-request.interface';
import { AuthService, type AuthSessionResult } from './auth.service';
import { ipEmailTracker, ipTracker } from './common/throttler-trackers';
import {
  CookieService,
  type CookieRequest,
} from './services/cookie.service';
import { TokenService } from './services/token.service';

@ApiTags('auth')
@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly cookieService: CookieService,
    private readonly tokenService: TokenService,
  ) {}

  @Post('signup')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register with email and password' })
  @Throttle({ default: { limit: 5, ttl: 3_600_000, getTracker: ipEmailTracker } })
  signup(@Body() dto: SignupDto) {
    return this.authService.signup(dto);
  }

  @Post('verify-email')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Verify email with a 6-digit OTP' })
  @Throttle({ default: { limit: 10, ttl: 900_000, getTracker: ipEmailTracker } })
  verifyEmail(@Body() dto: VerifyEmailDto) {
    return this.authService.verifyEmail(dto);
  }

  @Post('resend-otp')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Resend the email verification OTP (60s cooldown)' })
  @Throttle({ default: { limit: 5, ttl: 900_000, getTracker: ipEmailTracker } })
  resendOtp(@Body() dto: ResendOtpDto) {
    return this.authService.resendOtp(dto);
  }

  @Post('login')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Sign in with email and password' })
  @Throttle({ default: { limit: 8, ttl: 900_000, getTracker: ipEmailTracker } })
  async login(
    @Body() dto: LoginDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.authService.login(dto);
    return this.applySession(res, result);
  }

  @Post('forgot-password')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Request a password reset OTP' })
  @Throttle({ default: { limit: 5, ttl: 900_000, getTracker: ipEmailTracker } })
  forgotPassword(@Body() dto: ForgotPasswordDto) {
    return this.authService.forgotPassword(dto);
  }

  @Post('verify-reset-otp')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Verify a password reset OTP and issue a reset grant' })
  @Throttle({ default: { limit: 10, ttl: 900_000, getTracker: ipEmailTracker } })
  verifyResetOtp(@Body() dto: VerifyResetOtpDto) {
    return this.authService.verifyResetOtp(dto);
  }

  @Post('reset-password')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Reset password with a single-use reset grant' })
  @Throttle({ default: { limit: 8, ttl: 900_000, getTracker: ipTracker } })
  async resetPassword(
    @Body() dto: ResetPasswordDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.authService.resetPassword(dto);
    this.cookieService.clearAuthCookies(res);
    return result;
  }

  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Rotate the refresh token and issue a new access token' })
  @Throttle({ default: { limit: 30, ttl: 900_000, getTracker: ipTracker } })
  async refresh(
    @Req() request: CookieRequest,
    @Body() dto: RefreshDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.cookieService.assertCsrf(request);
    const rawToken = this.cookieService.getRefreshToken(
      request,
      dto.refreshToken,
    );
    if (!rawToken) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    const result = await this.authService.refresh(rawToken);
    return this.applySession(res, result);
  }

  @Post('logout')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Revoke the current refresh-token session' })
  @Throttle({ default: { limit: 20, ttl: 900_000, getTracker: ipTracker } })
  async logout(
    @Req() request: CookieRequest,
    @Body() dto: RefreshDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.cookieService.assertCsrf(request);
    let sessionId: string | null = null;
    const authorization = request.headers.authorization;
    if (authorization?.startsWith('Bearer ')) {
      try {
        sessionId = (
          await this.tokenService.verifyAccessToken(authorization.slice(7))
        ).sid;
      } catch {
        // Logout must still clear cookies when the access token has expired.
      }
    }

    const result = await this.authService.logout(
      this.cookieService.getRefreshToken(request, dto.refreshToken),
      sessionId,
    );
    this.cookieService.clearAuthCookies(res);
    return result;
  }

  @Post('logout-all')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth('jwt')
  @UseGuards(UnifiedAuthGuard)
  @ApiOperation({ summary: 'Revoke all refresh-token sessions for the current user' })
  @Throttle({ default: { limit: 10, ttl: 900_000, getTracker: ipTracker } })
  async logoutAll(
    @CurrentUser() user: AuthenticatedUser,
    @Req() request: CookieRequest,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.cookieService.assertCsrf(request);
    const result = await this.authService.logoutAll(user.userId);
    this.cookieService.clearAuthCookies(res);
    return result;
  }

  @Post('change-password')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth('jwt')
  @UseGuards(UnifiedAuthGuard)
  @ApiOperation({ summary: 'Change password for a password-authenticated account' })
  @Throttle({ default: { limit: 8, ttl: 900_000, getTracker: ipTracker } })
  async changePassword(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: ChangePasswordDto,
    @Req() request: CookieRequest,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.cookieService.assertCsrf(request);
    const result = await this.authService.changePassword(
      user.userId,
      user.authMethod === 'PASSWORD' ? user.sessionId : null,
      dto,
    );
    this.cookieService.clearAuthCookies(res);
    return result;
  }

  @Get('me')
  @ApiBearerAuth('jwt')
  @UseGuards(UnifiedAuthGuard)
  @ApiOperation({ summary: 'Get the current internal application user' })
  me(@CurrentUser() user: AuthenticatedUser) {
    return this.authService.me(user.userId);
  }

  @Post('request-account-link')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth('jwt')
  @UseGuards(UnifiedAuthGuard)
  @ApiOperation({ summary: 'Send an OTP to the verified Clerk email to link password auth' })
  @Throttle({ default: { limit: 5, ttl: 900_000, getTracker: ipTracker } })
  requestAccountLink(@CurrentUser() user: AuthenticatedUser) {
    return this.authService.requestAccountLink(user.userId);
  }

  @Post('link-password')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth('jwt')
  @UseGuards(UnifiedAuthGuard)
  @ApiOperation({ summary: 'Add password authentication to a verified Clerk account' })
  @Throttle({ default: { limit: 5, ttl: 900_000, getTracker: ipTracker } })
  async linkPassword(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: LinkPasswordDto,
    @Req() request: CookieRequest,
  ) {
    this.cookieService.assertCsrf(request);
    return this.authService.linkPassword(user.userId, dto);
  }

  @Post('link-clerk')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth('jwt')
  @UseGuards(UnifiedAuthGuard)
  @ApiOperation({ summary: 'Link a verified Clerk identity to a verified password account' })
  @Throttle({ default: { limit: 5, ttl: 900_000, getTracker: ipTracker } })
  async linkClerk(
    @CurrentUser() user: AuthenticatedUser,
    @Headers('x-clerk-token') clerkToken: string | undefined,
    @Req() request: CookieRequest,
  ) {
    this.cookieService.assertCsrf(request);
    if (!clerkToken) {
      throw new BadRequestException('X-Clerk-Token header is required');
    }
    return this.authService.linkClerk(user.userId, clerkToken);
  }

  private applySession(res: Response, result: AuthSessionResult) {
    this.cookieService.setAuthCookies(res, {
      refreshToken: result.refreshToken,
      csrfToken: result.csrfToken,
      maxAgeMs: result.refreshMaxAgeMs,
    });

    return {
      accessToken: result.accessToken,
      refreshToken: result.refreshToken,
      csrfToken: result.csrfToken,
      user: result.user,
    };
  }
}
