import { BadRequestException } from '@nestjs/common';
import { createAuthHarness } from '../utils/auth-test-harness';

describe('PasswordService & TokenService', () => {
  it('hashes with Argon2id and verifies correct and incorrect passwords', async () => {
    const { passwordService } = await createAuthHarness();
    const hash = await passwordService.hash('Str0ng!Passphrase');

    expect(hash).toMatch(/^\$argon2id\$v=19\$/);
    expect(hash).not.toContain('Str0ng!Passphrase');
    await expect(passwordService.verify(hash, 'Str0ng!Passphrase')).resolves.toBe(true);
    await expect(passwordService.verify(hash, 'Wr0ng!Passphrase')).resolves.toBe(false);
    await expect(passwordService.verify('not-a-hash', 'Str0ng!Passphrase')).resolves.toBe(false);
    await expect(passwordService.verifyDummy('anything')).resolves.toBeUndefined();
  });

  it('enforces the password policy and rejects identifiers in passwords', async () => {
    const { passwordService } = await createAuthHarness();

    expect(() => passwordService.assertStrongPassword('short1!A')).toThrow(
      BadRequestException,
    );
    expect(() => passwordService.assertStrongPassword('alllowercase123!')).toThrow(
      BadRequestException,
    );
    expect(() =>
      passwordService.assertStrongPassword('Str0ng!Passphrase', 'jane@example.com'),
    ).not.toThrow();
    expect(() =>
      passwordService.assertStrongPassword('JaneDoe!123456', 'Jane'),
    ).toThrow(/must not contain/);
  });

  it('generates 6-digit OTPs, keyed HMAC hashes and constant-time comparisons', async () => {
    const { tokenService } = await createAuthHarness();

    for (let i = 0; i < 20; i++) {
      expect(tokenService.generateOtp()).toMatch(/^\d{6}$/);
    }

    const hashA = tokenService.hashSecretValue('123456', 'email-otp:EMAIL_VERIFICATION');
    const hashB = tokenService.hashSecretValue('123456', 'email-otp:PASSWORD_RESET');
    const hashC = tokenService.hashSecretValue('123456', 'email-otp:EMAIL_VERIFICATION');

    expect(hashA).toMatch(/^[0-9a-f]{64}$/);
    expect(hashA).not.toContain('123456');
    expect(hashA).not.toBe(hashB); // Domain separation by purpose.
    expect(hashA).toBe(hashC);
    expect(tokenService.secureEquals(hashA, hashC)).toBe(true);
    expect(tokenService.secureEquals(hashA, hashB)).toBe(false);
    expect(tokenService.secureEquals(hashA, 'short')).toBe(false);
    expect(tokenService.generateSecureToken()).not.toBe(tokenService.generateSecureToken());
  });

  it('signs and verifies short-lived app access tokens with issuer/audience', async () => {
    const { tokenService } = await createAuthHarness();

    const token = await tokenService.signAccessToken({
      userId: 'user-123',
      sessionId: 'family-456',
    });

    expect(tokenService.decodeIssuer(token)).toBe('applytrack');
    const payload = await tokenService.verifyAccessToken(token);
    expect(payload).toMatchObject({
      sub: 'user-123',
      sid: 'family-456',
      authMethod: 'PASSWORD',
      typ: 'access',
      iss: 'applytrack',
      aud: 'applytrack-api',
    });
    await expect(tokenService.verifyAccessToken(`${token}tampered`)).rejects.toThrow(
      /Invalid or expired access token/,
    );
    expect(tokenService.decodeIssuer('not.a.jwt')).toBeNull();
  });
});
