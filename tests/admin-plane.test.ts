// Link de nova senha × administrador desabilitado: desabilitar vale mais que qualquer link gerado antes.
// Roda o Worker de verdade, com as migrações do repositório, em SQLite na memória. Uso: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker, { type Env } from '../worker/index';

const ORIGIN = 'https://site.example', SETUP = 'instalacao-de-teste';
const OLD = 'senha-antiga-de-teste', NEW = 'senha-nova-de-teste';

// Site novo com duas administradoras: Ana (primeiro acesso) e Bia (convidada pelo consulmenos).
async function site() {
  const db = new DatabaseSync(':memory:'), dir = new URL('../migrations/', import.meta.url);
  for (const file of readdirSync(dir).sort()) db.exec(readFileSync(new URL(file, dir), 'utf8'));
  // `afterConsume` encaixa outra requisição logo depois de o aceite consumir o link.
  const hook: { afterConsume?: () => Promise<unknown> } = {};
  const prepare = (sql: string) => {
    const statement = db.prepare(sql); let values: any[] = [];
    const d1 = {
      bind(...v: unknown[]) { values = v; return d1; },
      async first(): Promise<any> {
        const row = statement.get(...values) ?? null, run = hook.afterConsume;
        if (run && /^DELETE FROM admin_invites WHERE token_hash/.test(sql)) { hook.afterConsume = undefined; await run(); }
        return row;
      },
      async all(): Promise<any> { return { results: statement.all(...values) }; },
      async run() { return { meta: { changes: Number(statement.run(...values).changes) } }; },
    };
    return d1;
  };
  const key = randomBytes(32).toString('base64url');
  const env = { DB: { prepare }, ADMIN_SETUP_TOKEN: SETUP, ADMIN_PLANE_ENABLED: 'true', ADMIN_PLANE_KEY_HASH: createHash('sha256').update(key).digest('hex') } as unknown as Env;
  async function call(path: string, body: unknown, headers: Record<string, string>) {
    const post = body !== undefined;
    const response = await worker.fetch(new Request(ORIGIN + path, { method: post ? 'POST' : 'GET', headers: post ? { 'Content-Type': 'application/json', ...headers } : headers, body: post ? JSON.stringify(body) : undefined }), env);
    return { status: response.status, data: await response.json() as any, cookie: response.headers.get('Set-Cookie')?.split(';')[0] ?? '' };
  }
  const plane = (path: string, body?: unknown) => call('/api/admin-plane' + path, body, { Authorization: 'Bearer ' + key });
  const web = (path: string, body?: unknown, cookie = '') => call('/api/auth/' + path, body, { Origin: ORIGIN, 'X-Site-Request': '1', Cookie: cookie });
  const accept = (link: string, password: string) => web('invite/accept', { token: link, password });
  const login = async (email: string, password: string) => (await web('login', { email, password })).status;
  const link = async (path: string, body: unknown = {}) => new URL((await plane(path, body)).data.inviteUrl).searchParams.get('convite')!;
  const row = (id: string) => ({ ...db.prepare('SELECT password_hash,disabled_at FROM admin_users WHERE id=?').get(id) }) as { password_hash: string; disabled_at: number | null };

  await web('setup', { setupToken: SETUP, name: 'Ana Teste', email: 'ana@example.com', password: OLD });
  await accept(await link('/admins', { name: 'Bia Teste', email: 'bia@example.com' }), OLD);
  const { items } = (await plane('/admins')).data, id = (email: string): string => items.find((a: any) => a.email === email).id;
  return { db, hook, plane, web, accept, login, link, row, ana: id('ana@example.com'), bia: id('bia@example.com') };
}

test('link gerado antes de desabilitar deixa de valer', async () => {
  const s = await site(), link = await s.link(`/admins/${s.bia}/reset`), before = s.row(s.bia).password_hash;
  assert.equal((await s.plane(`/admins/${s.bia}/disable`, {})).status, 200);
  assert.equal((await s.web('invite?token=' + link)).status, 404);
  const r = await s.accept(link, NEW);
  assert.deepEqual([r.status, r.cookie], [404, '']);
  assert.ok(s.row(s.bia).disabled_at, 'a conta continua desabilitada');
  assert.equal(s.row(s.bia).password_hash, before, 'a senha não muda');
});

test('link antigo não volta a valer quando a conta é habilitada', async () => {
  const s = await site(), link = await s.link(`/admins/${s.bia}/reset`);
  await s.plane(`/admins/${s.bia}/disable`, {});
  assert.equal((await s.plane(`/admins/${s.bia}/enable`, {})).status, 200);
  assert.equal((await s.accept(link, NEW)).status, 404);
  assert.equal(await s.login('bia@example.com', OLD), 200);
});

test('desabilitar durante o aceite vence o link', async () => {
  const s = await site(), link = await s.link(`/admins/${s.bia}/reset`), before = s.row(s.bia).password_hash;
  s.db.exec('UPDATE admin_invites SET created_at=created_at-60'); // link gerado há um minuto
  let disabled = 0;
  s.hook.afterConsume = async () => { disabled = (await s.plane(`/admins/${s.bia}/disable`, {})).status; };
  const r = await s.accept(link, NEW);
  assert.deepEqual([disabled, r.status, r.cookie], [200, 404, '']);
  assert.ok(s.row(s.bia).disabled_at, 'a conta continua desabilitada');
  assert.equal(s.row(s.bia).password_hash, before, 'a senha não muda');
});

test('link gerado depois de desabilitar reativa a conta, sem reviver a senha antiga', async () => {
  const s = await site();
  await s.plane(`/admins/${s.bia}/disable`, {});
  const link = await s.link(`/admins/${s.bia}/reset`);
  assert.equal(await s.login('bia@example.com', OLD), 401);
  const r = await s.accept(link, NEW);
  assert.equal(r.status, 200);
  assert.equal((await s.web('state', undefined, r.cookie)).data.user.email, 'bia@example.com');
  assert.equal(s.row(s.bia).disabled_at, null);
  assert.deepEqual([await s.login('bia@example.com', OLD), await s.login('bia@example.com', NEW)], [401, 200]);
});

test('desabilitar de novo mata o link gerado depois da primeira vez', async () => {
  const s = await site();
  await s.plane(`/admins/${s.bia}/disable`, {});
  const link = await s.link(`/admins/${s.bia}/reset`);
  assert.equal((await s.plane(`/admins/${s.bia}/disable`, {})).status, 404); // já desabilitada, mas a limpeza é refeita
  assert.equal((await s.accept(link, NEW)).status, 404);
  assert.ok(s.row(s.bia).disabled_at, 'a conta continua desabilitada');
});

test('recusar desabilitar a última conta ativa não mata o link dela', async () => {
  const s = await site();
  await s.plane(`/admins/${s.bia}/disable`, {});
  const link = await s.link(`/admins/${s.ana}/reset`);
  assert.equal((await s.plane(`/admins/${s.ana}/disable`, {})).status, 409);
  assert.equal((await s.accept(link, NEW)).status, 200);
});

test('convite e link de nova senha valem uma vez só', async () => {
  const s = await site(), invite = await s.link('/admins', { name: 'Caio Teste', email: 'caio@example.com' });
  assert.deepEqual([(await s.accept(invite, OLD)).status, (await s.accept(invite, NEW)).status], [200, 404]);
  const link = await s.link(`/admins/${s.bia}/reset`);
  assert.deepEqual([(await s.accept(link, NEW)).status, (await s.accept(link, OLD)).status], [200, 404]);
  assert.deepEqual([await s.login('bia@example.com', OLD), await s.login('bia@example.com', NEW)], [401, 200]);
});
