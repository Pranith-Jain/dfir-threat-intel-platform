/**
 * Org membership authorization regressions.
 *
 * Pool D1 starts unmigrated, so the DDL mirrors migrations/0025_users_orgs.sql.
 * The bug: both member-management handlers checked only `isOrgMember()`, so any
 * member could add an admin or remove the owner.
 */
import { env } from 'cloudflare:test';
import { describe, it, expect, beforeAll } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import orgsRouter from '../../src/routes/orgs';

const testEnv = env as unknown as Env;
const db = () => testEnv.BRIEFINGS_DB!;

function mockCtx() {
  return { waitUntil: (_p: Promise<unknown>) => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
}

function setup() {
  const app = new Hono<{ Bindings: Env }>();
  app.route('/api/v1/orgs', orgsRouter);
  return app;
}

async function hashToken(token: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const run = crypto.randomUUID().slice(0, 8);
const ORG = `org-${run}`;
const OWNER = `owner-${run}`;
const ADMIN = `admin-${run}`;
const MEMBER = `member-${run}`;
const NEWBIE = `newbie-${run}`;
const NEWADMIN = `newadmin-${run}`;
const tokens = {
  owner: `owner-token-${run}`,
  admin: `admin-token-${run}`,
  member: `member-token-${run}`,
};

async function requestAs(role: keyof typeof tokens, path: string, init?: RequestInit) {
  return setup().request(
    path,
    {
      ...init,
      headers: {
        cookie: `session_token=${tokens[role]}`,
        'content-type': 'application/json',
        ...(init?.headers ?? {}),
      },
    },
    testEnv,
    mockCtx()
  );
}

beforeAll(async () => {
  const d = db();
  await d
    .prepare(
      `CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, email_verified INTEGER NOT NULL DEFAULT 0,
        password_hash TEXT NOT NULL, display_name TEXT, avatar_url TEXT, created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL, last_login_at TEXT)`
    )
    .run();
  await d
    .prepare(
      `CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT UNIQUE NOT NULL, description TEXT,
        avatar_url TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`
    )
    .run();
  await d
    .prepare(
      `CREATE TABLE IF NOT EXISTS org_members (
        id TEXT PRIMARY KEY, org_id TEXT NOT NULL, user_id TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('owner','admin','member','viewer')),
        joined_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(org_id, user_id))`
    )
    .run();
  await d
    .prepare(
      `CREATE TABLE IF NOT EXISTS user_sessions (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
        ip_address TEXT, user_agent TEXT, expires_at TEXT NOT NULL, created_at TEXT NOT NULL)`
    )
    .run();

  for (const id of [OWNER, ADMIN, MEMBER, NEWBIE, NEWADMIN]) {
    await d
      .prepare(
        "INSERT OR IGNORE INTO users (id, email, password_hash, created_at, updated_at) VALUES (?, ?, 'x', datetime('now'), datetime('now'))"
      )
      .bind(id, `${id}@example.test`)
      .run();
  }
  await d
    .prepare(
      "INSERT OR IGNORE INTO organizations (id, name, slug, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))"
    )
    .bind(ORG, 'Test Org', ORG, OWNER)
    .run();
  for (const [userId, role] of [
    [OWNER, 'owner'],
    [ADMIN, 'admin'],
    [MEMBER, 'member'],
  ] as const) {
    await d
      .prepare(
        "INSERT OR IGNORE INTO org_members (id, org_id, user_id, role, joined_at) VALUES (?, ?, ?, ?, datetime('now'))"
      )
      .bind(`${role}-${run}`, ORG, userId, role)
      .run();
  }
  for (const [role, userId] of [
    ['owner', OWNER],
    ['admin', ADMIN],
    ['member', MEMBER],
  ] as const) {
    await d
      .prepare(
        "INSERT OR IGNORE INTO user_sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, datetime('now','+1 day'), datetime('now'))"
      )
      .bind(`session-${role}-${run}`, userId, await hashToken(tokens[role]))
      .run();
  }
});

describe('org member management authorization', () => {
  it('forbids a member from adding an admin', async () => {
    const res = await requestAs('member', `/api/v1/orgs/${ORG}/members`, {
      method: 'POST',
      body: JSON.stringify({ email: `${NEWBIE}@example.test`, role: 'admin' }),
    });
    expect(res.status).toBe(403);
  });

  it('forbids a member from removing the owner', async () => {
    const res = await requestAs('member', `/api/v1/orgs/${ORG}/members/${OWNER}`, { method: 'DELETE' });
    expect(res.status).toBe(403);
  });

  it('forbids assigning the owner role via the API', async () => {
    const res = await requestAs('admin', `/api/v1/orgs/${ORG}/members`, {
      method: 'POST',
      body: JSON.stringify({ email: `${NEWADMIN}@example.test`, role: 'owner' }),
    });
    expect(res.status).toBe(403);
  });

  it('forbids an admin from removing the owner', async () => {
    const res = await requestAs('admin', `/api/v1/orgs/${ORG}/members/${OWNER}`, { method: 'DELETE' });
    expect(res.status).toBe(403);
    const owner = await db()
      .prepare('SELECT role FROM org_members WHERE org_id = ? AND user_id = ?')
      .bind(ORG, OWNER)
      .first<{ role: string }>();
    expect(owner?.role).toBe('owner');
  });

  it('lets an admin add a plain member', async () => {
    const res = await requestAs('admin', `/api/v1/orgs/${ORG}/members`, {
      method: 'POST',
      body: JSON.stringify({ email: `${NEWBIE}@example.test`, role: 'member' }),
    });
    expect(res.status).toBe(200);
    const row = await db()
      .prepare('SELECT role FROM org_members WHERE org_id = ? AND user_id = ?')
      .bind(ORG, NEWBIE)
      .first<{ role: string }>();
    expect(row?.role).toBe('member');
  });

  it('lets the owner remove a member', async () => {
    const res = await requestAs('owner', `/api/v1/orgs/${ORG}/members/${NEWBIE}`, { method: 'DELETE' });
    expect(res.status).toBe(200);
    const row = await db()
      .prepare('SELECT id FROM org_members WHERE org_id = ? AND user_id = ?')
      .bind(ORG, NEWBIE)
      .first<{ id: string }>();
    expect(row).toBeNull();
  });

  it('keeps ordinary member listing available to members', async () => {
    const res = await requestAs('member', `/api/v1/orgs/${ORG}/members`);
    expect(res.status).toBe(200);
  });
});
