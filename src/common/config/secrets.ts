import type { ConfigService } from '@nestjs/config';

/**
 * Reads a server-side secret that must never be omitted or short.
 * Throws at startup rather than silently falling back to an insecure default.
 */
export function requireSecret(config: ConfigService, key: string): string {
  const value = config.get<string>(key)?.trim();
  if (!value || value.length < 32) {
    throw new Error(`${key} must be configured with at least 32 characters`);
  }
  return value;
}
