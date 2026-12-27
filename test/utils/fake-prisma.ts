import { randomUUID } from 'node:crypto';
import { Prisma } from '@prisma/client';

type Row = Record<string, unknown>;

interface UniqueSpec {
  name: string;
  fields: string[];
}

interface CollectionConfig {
  table: string;
  primaryKey: string;
  unique: UniqueSpec[];
  defaults: Record<string, unknown>;
  timestamps?: { createdAt?: string; updatedAt?: string };
}

type Where = Record<string, unknown>;
type Data = Record<string, unknown>;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function uniqueError(): Prisma.PrismaClientKnownRequestError {
  return new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
    code: 'P2002',
    clientVersion: '6.19.3',
  });
}

function compareValues(actual: unknown, operand: unknown): number | null {
  if (actual instanceof Date && operand instanceof Date) {
    return actual.getTime() - operand.getTime();
  }
  if (typeof actual === 'number' && typeof operand === 'number') {
    return actual - operand;
  }
  return null;
}

function matchesField(actual: unknown, condition: unknown): boolean {
  if (isObject(condition)) {
    for (const [operator, operand] of Object.entries(condition)) {
      switch (operator) {
        case 'gt': {
          const cmp = compareValues(actual, operand);
          if (cmp === null || cmp <= 0) return false;
          break;
        }
        case 'gte': {
          const cmp = compareValues(actual, operand);
          if (cmp === null || cmp < 0) return false;
          break;
        }
        case 'lt': {
          const cmp = compareValues(actual, operand);
          if (cmp === null || cmp >= 0) return false;
          break;
        }
        case 'lte': {
          const cmp = compareValues(actual, operand);
          if (cmp === null || cmp > 0) return false;
          break;
        }
        case 'not':
          if (matchesField(actual, operand)) return false;
          break;
        case 'in':
          if (!Array.isArray(operand) || !operand.includes(actual)) return false;
          break;
        case 'contains':
          if (typeof actual !== 'string' || typeof operand !== 'string' || !actual.includes(operand)) return false;
          break;
        default:
          if (actual !== operand) return false;
      }
    }
    return true;
  }
  return actual === condition;
}

function matches(row: Row, where?: Where): boolean {
  if (!where) return true;
  return Object.entries(where).every(([key, condition]) =>
    matchesField(row[key], condition),
  );
}

function resolveWhere(config: CollectionConfig, where: Where): Where {
  for (const spec of config.unique) {
    const composite = where[spec.name];
    if (isObject(composite)) {
      return Object.fromEntries(spec.fields.map((field) => [field, composite[field]]));
    }
  }
  return where;
}

function project(row: Row, args?: { select?: Record<string, unknown>; include?: Record<string, unknown> }): Row {
  if (args?.select) {
    return Object.fromEntries(
      Object.keys(args.select)
        .filter((key) => args.select?.[key])
        .map((key) => [key, row[key]]),
    );
  }
  return { ...row };
}

function applyUpdate(row: Row, data: Data, config: CollectionConfig): void {
  for (const [key, value] of Object.entries(data)) {
    if (isObject(value) && typeof value.increment === 'number') {
      row[key] = Number(row[key] ?? 0) + value.increment;
    } else if (value !== undefined) {
      row[key] = value;
    }
  }
  if (config.timestamps?.updatedAt) {
    row[config.timestamps.updatedAt] = new Date();
  }
}

function sortRows(rows: Row[], orderBy?: Record<string, string> | Array<Record<string, string>>): Row[] {
  if (!orderBy) return rows;
  const clauses = Array.isArray(orderBy) ? orderBy : [orderBy];
  return [...rows].sort((left, right) => {
    for (const clause of clauses) {
      for (const [key, direction] of Object.entries(clause)) {
        const a = left[key];
        const b = right[key];
        if (a === b) continue;
        const cmp =
          a instanceof Date && b instanceof Date
            ? a.getTime() - b.getTime()
            : String(a).localeCompare(String(b));
        return direction === 'desc' ? -cmp : cmp;
      }
    }
    return 0;
  });
}

class FakeDelegate {
  private rows: Row[] = [];
  private relations: Record<string, FakeDelegate> = {};

  constructor(private readonly config: CollectionConfig) {}

  setRelations(relations: Record<string, FakeDelegate>): void {
    this.relations = relations;
  }

  snapshot(): Row[] {
    return this.rows.map((row) => ({ ...row }));
  }

  restore(rows: Row[]): void {
    this.rows = rows.map((row) => ({ ...row }));
  }

  private assertUnique(candidate: Row, excludeId?: unknown): void {
    for (const spec of this.config.unique) {
      if (spec.fields.some((field) => candidate[field] === null || candidate[field] === undefined)) {
        continue; // PostgreSQL treats NULLs as distinct in unique indexes.
      }
      const conflict = this.rows.some(
        (row) =>
          row[this.config.primaryKey] !== excludeId &&
          spec.fields.every((field) => row[field] === candidate[field]),
      );
      if (conflict) {
        throw uniqueError();
      }
    }
  }

  create(args: { data: Data }): Row {
    const now = new Date();
    const row: Row = { ...this.config.defaults };
    for (const [key, value] of Object.entries(args.data)) {
      if (isObject(value) && 'connect' in value) {
        continue; // Relation connect is validated via foreign keys in PostgreSQL.
      }
      row[key] = value;
    }
    if (!row[this.config.primaryKey]) {
      row[this.config.primaryKey] = randomUUID();
    }
    if (this.config.timestamps?.createdAt && !row.createdAt) {
      row.createdAt = now;
    }
    if (this.config.timestamps?.updatedAt && !row.updatedAt) {
      row.updatedAt = now;
    }
    this.assertUnique(row);
    this.rows.push(row);
    return { ...row };
  }

  findUnique(args: { where: Where; select?: Record<string, unknown>; include?: Record<string, unknown> }): Row | null {
    const where = resolveWhere(this.config, args.where);
    const row = this.rows.find((candidate) => matches(candidate, where));
    if (!row) return null;
    const projected = project(row, args);
    const nested =
      (args.include?.authIdentities as { where?: Where; select?: Record<string, unknown> } | undefined) ??
      ((args.select?.authIdentities as { where?: Where; select?: Record<string, unknown> } | undefined));
    if (nested && this.relations.authIdentity) {
      projected.authIdentities = this.relations.authIdentity
        .snapshot()
        .filter(
          (identity) =>
            identity.userId === row.id && matches(identity, nested.where ?? {}),
        )
        .map((identity) => project(identity, nested));
    }
    return projected;
  }

  findFirst(args?: { where?: Where; orderBy?: Record<string, string> | Array<Record<string, string>>; select?: Record<string, unknown> }): Row | null {
    const found = sortRows(
      this.rows.filter((row) => matches(row, args?.where)),
      args?.orderBy,
    )[0];
    return found ? project(found, args) : null;
  }

  findMany(args?: { where?: Where; orderBy?: Record<string, string> | Array<Record<string, string>>; select?: Record<string, unknown> }): Row[] {
    return sortRows(
      this.rows.filter((row) => matches(row, args?.where)),
      args?.orderBy,
    ).map((row) => project(row, args));
  }

  update(args: { where: Where; data: Data; select?: Record<string, unknown> }): Row {
    const where = resolveWhere(this.config, args.where);
    const row = this.rows.find((candidate) => matches(candidate, where));
    if (!row) {
      throw new Prisma.PrismaClientKnownRequestError('Record not found', {
        code: 'P2025',
        clientVersion: '6.19.3',
      });
    }
    const next = { ...row };
    applyUpdate(next, args.data, this.config);
    this.assertUnique(next, row[this.config.primaryKey]);
    Object.assign(row, next);
    return project(row, args);
  }

  updateMany(args: { where?: Where; data: Data }): { count: number } {
    let count = 0;
    for (const row of this.rows) {
      if (!matches(row, args.where)) continue;
      const next = { ...row };
      applyUpdate(next, args.data, this.config);
      this.assertUnique(next, row[this.config.primaryKey]);
      Object.assign(row, next);
      count += 1;
    }
    return { count };
  }

  upsert(args: { where: Where; create: Data; update: Data }): Row {
    const existing = this.findUnique({ where: args.where });
    if (existing) {
      return this.update({ where: resolveWhere(this.config, args.where), data: args.update });
    }
    return this.create({ data: args.create });
  }

  deleteMany(args?: { where?: Where }): Promise<{ count: number }> {
    return Promise.resolve().then(() => {
      const before = this.rows.length;
      this.rows = this.rows.filter((row) => !matches(row, args?.where));
      return { count: before - this.rows.length };
    });
  }
}

const COLLECTIONS: Record<string, CollectionConfig> = {
  user: {
    table: 'users',
    primaryKey: 'id',
    unique: [
      { name: 'email', fields: ['email'] },
      { name: 'clerkId', fields: ['clerkId'] },
    ],
    defaults: { isActive: true, emailVerified: false, createdAt: new Date(), updatedAt: new Date() },
    timestamps: { createdAt: 'createdAt', updatedAt: 'updatedAt' },
  },
  authIdentity: {
    table: 'auth_identities',
    primaryKey: 'id',
    unique: [
      { name: 'userId_provider', fields: ['userId', 'provider'] },
      { name: 'provider_providerUserId', fields: ['provider', 'providerUserId'] },
    ],
    defaults: { createdAt: new Date(), updatedAt: new Date() },
    timestamps: { createdAt: 'createdAt', updatedAt: 'updatedAt' },
  },
  emailOtp: {
    table: 'email_otps',
    primaryKey: 'id',
    unique: [],
    defaults: { attempts: 0, consumedAt: null, createdAt: new Date(), lastSentAt: new Date() },
    timestamps: { createdAt: 'createdAt' },
  },
  passwordResetGrant: {
    table: 'password_reset_grants',
    primaryKey: 'id',
    unique: [{ name: 'tokenHash', fields: ['tokenHash'] }],
    defaults: { consumedAt: null, createdAt: new Date() },
    timestamps: { createdAt: 'createdAt' },
  },
  refreshToken: {
    table: 'refresh_tokens',
    primaryKey: 'id',
    unique: [{ name: 'tokenHash', fields: ['tokenHash'] }],
    defaults: { revokedAt: null, lastUsedAt: null, createdAt: new Date() },
    timestamps: { createdAt: 'createdAt' },
  },
  rateLimitRecord: {
    table: 'rate_limit_records',
    primaryKey: 'key',
    unique: [],
    defaults: {},
  },
};

/** In-memory Prisma stand-in used exclusively by automated tests. */
export class FakePrisma {
  readonly user = new FakeDelegate(COLLECTIONS.user);
  readonly authIdentity = new FakeDelegate(COLLECTIONS.authIdentity);
  readonly emailOtp = new FakeDelegate(COLLECTIONS.emailOtp);
  readonly passwordResetGrant = new FakeDelegate(COLLECTIONS.passwordResetGrant);
  readonly refreshToken = new FakeDelegate(COLLECTIONS.refreshToken);
  readonly rateLimitRecord = new FakeDelegate(COLLECTIONS.rateLimitRecord);

  constructor() {
    const relations = { authIdentity: this.authIdentity };
    this.user.setRelations(relations);
  }

  async $transaction<T>(fn: (tx: FakePrisma) => Promise<T> | T): Promise<T> {
    const delegates = [
      this.user,
      this.authIdentity,
      this.emailOtp,
      this.passwordResetGrant,
      this.refreshToken,
      this.rateLimitRecord,
    ];
    const snapshots = delegates.map((delegate) => delegate.snapshot());
    try {
      return await fn(this);
    } catch (error) {
      delegates.forEach((delegate, index) => delegate.restore(snapshots[index]));
      throw error;
    }
  }

  async $queryRaw(raw?: string | Prisma.Sql): Promise<Row[]> {
    // Handle rate limit records queries from PrismaThrottlerStorage
    if (typeof raw === 'string' && raw.includes('rate_limit_records')) {
      // Check if this is an INSERT ... ON CONFLICT ... RETURNING query
      if (raw.includes('INSERT INTO "rate_limit_records"')) {
        // First insert always returns the newly inserted row with hits=1
        return [{ hits: 1, expires_at: new Date(Date.now() + 60_000), blocked_until: null }];
      }
      if (raw.includes('ON CONFLICT ("key") DO UPDATE')) {
        // Simulate an existing row being updated
        return [{ hits: 3, expires_at: new Date(Date.now() + 60_000), blocked_until: null }];
      }
    }
    return [];
  }
}
