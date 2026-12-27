import {
  BadRequestException,
  Injectable,
  Logger,
  OnModuleInit,
} from '@nestjs/common';
import {
  argon2id,
  hash,
  verify,
  type HashOptions,
} from 'argon2';
import {
  PASSWORD_POLICY,
  PASSWORD_POLICY_MESSAGE,
} from '../../common/auth-policy';

const ARGON2_OPTIONS: HashOptions = {
  type: argon2id,
  memoryCost: 19456, // 19 MiB, OWASP recommendation for Argon2id
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
};

@Injectable()
export class PasswordService implements OnModuleInit {
  private readonly logger = new Logger(PasswordService.name);
  private dummyHash: string | null = null;

  async onModuleInit(): Promise<void> {
    // Used to equalize timing when a login email has no password identity.
    this.dummyHash = await this.makeDummyHash();
  }

  async hash(password: string): Promise<string> {
    return hash(password, ARGON2_OPTIONS);
  }

  async verify(passwordHash: string, password: string): Promise<boolean> {
    try {
      return await verify(passwordHash, password);
    } catch {
      this.logger.warn('Password verification failed for a malformed hash');
      return false;
    }
  }

  async verifyDummy(password: string): Promise<void> {
    const dummyHash = this.dummyHash ?? (await this.makeDummyHash());
    this.dummyHash = dummyHash;
    await verify(dummyHash, password).catch(() => false);
  }

  assertStrongPassword(password: string, ...identifiers: string[]): void {
    if (!PASSWORD_POLICY.test(password)) {
      throw new BadRequestException(PASSWORD_POLICY_MESSAGE);
    }

    const normalized = password.toLowerCase();
    for (const identifier of identifiers) {
      const value = identifier?.trim().toLowerCase();
      if (value && value.length >= 4 && normalized.includes(value)) {
        throw new BadRequestException(
          'Password must not contain your name or email address',
        );
      }
    }
  }

  private makeDummyHash(): Promise<string> {
    return hash(`dummy-${Date.now()}-${Math.random()}`, ARGON2_OPTIONS);
  }
}
