import { INestApplication, ValidationPipe } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { AppModule } from '../../src/app.module';
import { EmailService } from '../../src/email/email.service';
import type { EmailTemplate } from '../../src/email/templates';
import { PrismaService } from '../../src/prisma/prisma.service';
import { TEST_CONFIG } from '../utils/auth-test-harness';
import { FakePrisma } from '../utils/fake-prisma';

describe('AuthController (HTTP)', () => {
  let app: INestApplication;
  let prisma: FakePrisma;
  let emailService: { send: jest.Mock<Promise<boolean>, [string, EmailTemplate]> };

  beforeAll(async () => {
    prisma = new FakePrisma();
    emailService = {
      send: jest.fn<Promise<boolean>, [string, EmailTemplate]>().mockResolvedValue(true),
    };

    const module = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(PrismaService)
      .useValue(prisma)
      .overrideProvider(EmailService)
      .useValue(emailService)
      .overrideProvider(ConfigService)
      .useValue({
        get: (key: string) => TEST_CONFIG[key] ?? process.env[key],
      })
      .compile();

    app = module.createNestApplication();
    app.setGlobalPrefix('api/v1');
    app.use(cookieParser());
    app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
    await app.init();
  });

  afterAll(async () => {
    if (app) await app.close();
  });

  const getOtp = () => {
    const calls = emailService.send.mock.calls;
    const template = calls[calls.length - 1][1];
    const match = /\b(\d{6})\b/.exec(template.text);
    if (!match) throw new Error('No OTP in email');
    return match[1];
  };

  it('runs signup, verify-email, login, me, refresh (with CSRF) and logout', async () => {
    const signup = await request(app.getHttpServer())
      .post('/api/v1/auth/signup')
      .send({ name: 'Jane Doe', email: 'Jane@Example.com', password: 'Str0ng!Passphrase' })
      .expect(201);
    expect(signup.body).toMatchObject({
      message: 'Account created. Please verify your email.',
      user: { email: 'jane@example.com', emailVerified: false },
    });
    expect(signup.body.user).not.toHaveProperty('passwordHash');

    const verify = await request(app.getHttpServer())
      .post('/api/v1/auth/verify-email')
      .send({ email: 'jane@example.com', otp: getOtp() });
    expect(verify.status).toBe(200);
    expect(verify.body.user.emailVerified).toBe(true);

    const login = await request(app.getHttpServer())
      .post('/api/v1/auth/login')
      .send({ email: 'jane@example.com', password: 'Str0ng!Passphrase' });
    expect(login.status).toBe(200);
    expect(login.body.accessToken).toBeTruthy();
    const cookies = login.headers['set-cookie'] as unknown as string[];
    expect(cookies.join(';')).toMatch(/applytrack_refresh=.*HttpOnly/);
    expect(cookies.join(';')).toMatch(/SameSite=Strict/i);

    const me = await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${login.body.accessToken}`);
    expect(me.status).toBe(200);
    expect(me.body).toMatchObject({ email: 'jane@example.com', authMethods: ['PASSWORD'] });

    const noCsrf = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set('Cookie', cookies)
      .send({});
    expect(noCsrf.status).toBe(403);

    const refreshed = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set('Cookie', cookies)
      .set('X-CSRF-Token', login.body.csrfToken)
      .send({});
    expect(refreshed.status).toBe(200);
    expect(refreshed.body.refreshToken).not.toBe(login.body.refreshToken);

    const logout = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set('Cookie', cookies)
      .set('X-CSRF-Token', login.body.csrfToken)
      .send({});
    expect(logout.status).toBe(200);
    expect((logout.headers['set-cookie'] as unknown as string[]).join(';')).toMatch(
      /applytrack_refresh=;/,
    );
  });

  it('rejects weak passwords at DTO validation', async () => {
    const weak = await request(app.getHttpServer())
      .post('/api/v1/auth/signup')
      .send({ name: 'Weak', email: 'weak@example.com', password: 'short' });
    expect(weak.status).toBe(400);
  });

  it('rejects signup requests with a missing email at DTO validation', async () => {
    const missingEmail = await request(app.getHttpServer())
      .post('/api/v1/auth/signup')
      .send({ name: 'Jane Doe', password: 'Str0ng!Passphrase' });
    expect(missingEmail.status).toBe(400);
  });

  it('rejects invalid OTP format at verify-email', async () => {
    const badOtp = await request(app.getHttpServer())
      .post('/api/v1/auth/verify-email')
      .send({ email: 'jane@example.com', otp: '12ab' });
    expect(badOtp.status).toBe(400);
  });
});
