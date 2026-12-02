/**
 * "Connect Discord" pressed on a service's own page: the link is made on the
 * account this browser is signed in as here, the person returns to that
 * service signed in, and the ticket site can read who its holder is on
 * Discord. On a node that reads no Discord roles (no guild in roles.json).
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HomeNode } from '../src/server.js';
import { hashPassword } from '../src/accounts.js';
import { verifyToken } from '../src/token.js';

const TICKETS_TOKEN = 'tickets-token-'.padEnd(40, 'x');
let node: HomeNode;
let base: string;
let ipSeq = 0;
let discordUser = { id: '501', username: 'ada_dc', global_name: 'Ada on Discord' };
const discordCalls: string[] = [];

before(async () => {
  const dir = mkdtempSync(join(tmpdir(), 'hn-discord-link-'));
  writeFileSync(join(dir, 'principals.json'), JSON.stringify({ principals: [] }));
  writeFileSync(join(dir, 'audiences.json'), JSON.stringify({ tickets: { redirect: 'https://tickets.test/signin', name: 'Tickets' } }));
  const fetchImpl = (async (input: string | URL | Request) => {
    const url = String(input);
    discordCalls.push(url);
    const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
    if (url.endsWith('/oauth2/token')) return ok({ access_token: 't', token_type: 'Bearer' });
    if (url.endsWith('/users/@me')) return ok(discordUser);
    return new Response('nope', { status: 500 }); // a member lookup would land here
  }) as typeof fetch;
  node = new HomeNode({
    iss: 'id.test', publicUrl: 'https://id.test', bind: '127.0.0.1', port: 0, dataDir: dir, configDir: dir,
    discordClientId: 'cid', discordClientSecret: 'secret', ticketsToken: TICKETS_TOKEN,
  }, { fetchImpl });
  base = `http://127.0.0.1:${await node.start()}`;
  for (const [username, name] of [['ada', 'Ada'], ['bo', 'Bo']] as const) {
    await node.accounts.add({ sub: `human:local:${username}`, username, name, password: await hashPassword(`${username} password 1`), scopes: ['members:member'], createdAt: '' });
  }
});
after(() => node.stop());

const hdrs = (extra: Record<string, string> = {}) => ({ 'x-real-ip': `10.6.${ipSeq >> 8 & 255}.${ipSeq++ & 255}`, ...extra });
const get = async (path: string, cookie = '', extra: Record<string, string> = {}) => {
  const r = await fetch(base + path, { headers: hdrs({ ...(cookie ? { cookie } : {}), ...extra }), redirect: 'manual' });
  return { status: r.status, location: r.headers.get('location'), setCookie: r.headers.getSetCookie(), text: await r.text() };
};
const stateOf = (html: string) => /"state":"([^"]+)"/.exec(html)![1]!;
async function sessionOf(username: string): Promise<string> {
  const r = await fetch(`${base}/login/password`, {
    method: 'POST', headers: hdrs({ 'content-type': 'application/json' }),
    body: JSON.stringify({ state: stateOf((await get('/login?audience=tickets')).text), username, password: `${username} password 1` }),
  });
  assert.equal(r.status, 200);
  return r.headers.getSetCookie().find((x) => x.startsWith('hn_session='))!.split(';')[0]!;
}
const holder = async (email: string) => {
  const r = await fetch(`${base}/tickets/${encodeURIComponent(email)}`, { headers: hdrs({ authorization: `Bearer ${TICKETS_TOKEN}` }) });
  return (await r.json()) as Record<string, any>;
};

test('from a service: Discord is linked to the signed-in account, which returns to that service signed in', async () => {
  const session = await sessionOf('ada');
  const start = await get('/login/discord/link?audience=tickets', session);
  assert.equal(start.status, 302);
  const to = new URL(start.location!);
  assert.equal(to.origin + to.pathname, 'https://discord.com/oauth2/authorize');
  assert.equal(to.searchParams.get('scope'), 'identify'); // no guild here: nothing but who they are
  const link = start.setCookie.find((x) => x.startsWith('hn_link='))!.split(';')[0]!;

  const cb = await get(`/oauth/callback?state=${to.searchParams.get('state')}&code=x`, link);
  assert.equal(cb.status, 302);
  assert.match(cb.location!, /^https:\/\/tickets\.test\/signin#token=/);
  const v = verifyToken(/#token=(.+)$/.exec(cb.location!)![1]!, { issuerId: node.issuer.id, iss: 'id.test', aud: 'tickets' });
  assert.ok(v.ok);
  assert.equal(v.payload.sub, 'human:local:ada');
  assert.deepEqual(node.accounts.byUsername('ada')!.discord && { id: node.accounts.byUsername('ada')!.discord!.id, name: node.accounts.byUsername('ada')!.discord!.name }, { id: '501', name: 'Ada on Discord' });
  assert.ok(!discordCalls.some((u) => u.includes('/member')), 'no member lookup without a guild');

  // "Continue with Discord" now opens that account
  const login = await get('/login?audience=tickets&via=discord');
  const again = await get(`/oauth/callback?state=${new URL(login.location!).searchParams.get('state')}&code=x`);
  assert.equal(again.status, 302);
  assert.match(again.location!, /^https:\/\/tickets\.test\/signin#token=/);
});

test('from a service: the link has to finish in the browser that started it', async () => {
  const session = await sessionOf('bo');
  const start = await get('/login/discord/link?audience=tickets', session);
  const state = new URL(start.location!).searchParams.get('state')!;
  discordUser = { id: '502', username: 'someone_else', global_name: 'Someone Else' };
  const cb = await get(`/oauth/callback?state=${state}&code=x`); // no hn_link cookie
  assert.equal(cb.status, 403);
  assert.equal(node.accounts.byUsername('bo')!.discord, undefined);
});

test('from a service: no session here, or Discord already linked, is that service\'s ordinary sign-in; an unknown service is refused', async () => {
  assert.equal((await get('/login/discord/link?audience=tickets')).location, '/login?audience=tickets');
  // the address the service sent along still fills the sign-in form
  assert.equal((await get('/login/discord/link?audience=tickets&email=ada%2Bx%40example.org')).location, '/login?audience=tickets&email=ada%2Bx%40example.org');
  assert.equal((await get('/login/discord/link?audience=tickets', await sessionOf('ada'))).location, '/login?audience=tickets');
  assert.equal((await get('/login/discord/link?audience=nowhere', await sessionOf('bo'))).status, 400);
});

test('a Discord account no account here knows is told how to connect it, not about roles', async () => {
  discordUser = { id: '503', username: 'stranger', global_name: 'Stranger' };
  const login = await get('/login?audience=tickets&via=discord');
  const cb = await get(`/oauth/callback?state=${new URL(login.location!).searchParams.get('state')}&code=x`);
  assert.equal(cb.status, 403);
  assert.match(cb.text, /isn(’|')t connected to an account here/);
  assert.doesNotMatch(cb.text, /role|guild/);
});

test('the ticket site reads its holder\'s Discord identity', async () => {
  node.tickets.add({ email: 'ada@example.org', source: 'api:tickets:human:1', audiences: ['tickets'], scopes: [] });
  node.tickets.add({ email: 'bo@example.org', source: 'api:tickets:human:2', audiences: ['tickets'], scopes: [] });
  assert.deepEqual(Object.keys(await holder('ada@example.org')).sort(), ['addedAt', 'held']); // not taken up yet
  node.tickets.claim('ada@example.org', 'human:local:ada');
  node.tickets.claim('bo@example.org', 'human:local:bo');
  const ada = await holder('ada@example.org');
  assert.equal(ada.claimedBy, 'human:local:ada');
  assert.deepEqual(ada.discord, { id: '501', name: 'Ada on Discord' });
  assert.equal((await holder('bo@example.org')).discord, undefined); // nothing linked
});
