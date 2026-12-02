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

const postJson = async (path: string, body: unknown, cookie = '') => {
  const r = await fetch(base + path, { method: 'POST', body: JSON.stringify(body), headers: hdrs({ 'content-type': 'application/json', ...(cookie ? { cookie } : {}) }) });
  return { status: r.status, setCookie: r.headers.getSetCookie(), body: (await r.json()) as Record<string, any> };
};
/** The confirm page's button, then on to Discord: the authorize URL and the browser's link cookie. */
async function pressConnect(session: string) {
  const start = await postJson('/login/discord/link', { audience: 'tickets' }, session);
  assert.equal(start.status, 200, JSON.stringify(start.body));
  const link = start.setCookie.find((x) => x.startsWith('hn_link='))!.split(';')[0]!;
  const u = new URL(start.body.url);
  const to = await get(u.pathname + u.search);
  assert.equal(to.status, 302);
  return { authorize: new URL(to.location!), link };
}

test('from a service: the page names the account, its button links Discord to it, and the person returns to that service signed in', async () => {
  const session = await sessionOf('ada');
  // the link itself starts nothing: it shows whose account this is, and waits for the button
  const ask = await get('/login/discord/link?audience=tickets', session);
  assert.equal(ask.status, 200);
  assert.match(ask.text, /You're signed in here as<\/p>\s*<p><b>Ada<\/b>/);
  assert.match(ask.text, /Connect Discord to this account/);
  assert.match(ask.text, /then back to <b>Tickets<\/b>/);
  assert.equal(ask.setCookie.length, 0);
  assert.equal(discordCalls.length, 0);

  const { authorize, link } = await pressConnect(session);
  assert.equal(authorize.origin + authorize.pathname, 'https://discord.com/oauth2/authorize');
  assert.equal(authorize.searchParams.get('scope'), 'identify'); // no guild here: nothing but who they are

  const cb = await get(`/oauth/callback?state=${authorize.searchParams.get('state')}&code=x`, link);
  assert.equal(cb.status, 302);
  assert.match(cb.location!, /^https:\/\/tickets\.test\/signin#token=/);
  const v = verifyToken(/#token=(.+)$/.exec(cb.location!)![1]!, { issuerId: node.issuer.id, iss: 'id.test', aud: 'tickets' });
  assert.ok(v.ok);
  assert.equal(v.payload.sub, 'human:local:ada');
  const d = node.accounts.byUsername('ada')!.discord!;
  assert.deepEqual([d.id, d.name], ['501', 'Ada on Discord']);
  assert.ok(!discordCalls.some((u) => u.includes('/member')), 'no member lookup without a guild');

  // "Continue with Discord" now opens that account
  const login = await get('/login?audience=tickets&via=discord');
  const again = await get(`/oauth/callback?state=${new URL(login.location!).searchParams.get('state')}&code=x`);
  assert.equal(again.status, 302);
  const v2 = verifyToken(/#token=(.+)$/.exec(again.location!)![1]!, { issuerId: node.issuer.id, iss: 'id.test', aud: 'tickets' });
  assert.ok(v2.ok);
  assert.equal(v2.payload.sub, 'human:local:ada');
});

test('from a service: the link has to finish in the browser that started it', async () => {
  const { authorize } = await pressConnect(await sessionOf('bo'));
  discordUser = { id: '502', username: 'someone_else', global_name: 'Someone Else' };
  const cb = await get(`/oauth/callback?state=${authorize.searchParams.get('state')}&code=x`); // no hn_link cookie
  assert.equal(cb.status, 403);
  assert.equal(node.accounts.byUsername('bo')!.discord, undefined);
});

test('from a service: the button needs the session, JSON, and an account without Discord', async () => {
  assert.equal((await postJson('/login/discord/link', { audience: 'tickets' })).status, 401); // no session
  assert.equal((await postJson('/login/discord/link', { audience: 'nowhere' }, await sessionOf('bo'))).status, 400);
  assert.equal((await postJson('/login/discord/link', { audience: 'tickets' }, await sessionOf('ada'))).status, 400); // connected already
  // a form posted from another site can't start it
  const form = await fetch(`${base}/login/discord/link`, { method: 'POST', body: new URLSearchParams({ audience: 'tickets' }), headers: hdrs({ cookie: await sessionOf('bo') }) });
  assert.equal(form.status, 415);
  assert.equal(node.accounts.byUsername('bo')!.discord, undefined);
});

test('from a service: no session here, Discord connected already, or a session for someone else, is a sign-in; an unknown service is refused', async () => {
  assert.equal((await get('/login/discord/link?audience=tickets')).location, '/login?audience=tickets');
  // the address the service sent along still fills the sign-in form
  assert.equal((await get('/login/discord/link?audience=tickets&email=ada%2Bx%40example.org')).location, '/login?audience=tickets&email=ada%2Bx%40example.org');
  assert.equal((await get('/login/discord/link?audience=tickets', await sessionOf('ada'))).location, '/login?audience=tickets');
  // the service means Bo's account; this browser is signed in here as someone else
  const bo = await sessionOf('bo');
  assert.equal((await get('/login/discord/link?audience=tickets&sub=human%3Alocal%3Asomeone', bo)).location, '/login?audience=tickets&switch=1');
  assert.equal((await get('/login/discord/link?audience=tickets&sub=human%3Alocal%3Abo', bo)).status, 200);
  assert.equal((await get('/login/discord/link?audience=nowhere', bo)).status, 400);
});

test('a Discord account no account here knows is told how to connect it, not about roles', async () => {
  discordUser = { id: '503', username: 'stranger', global_name: 'Stranger' };
  const login = await get('/login?audience=tickets&via=discord');
  const cb = await get(`/oauth/callback?state=${new URL(login.location!).searchParams.get('state')}&code=x`);
  assert.equal(cb.status, 403);
  assert.match(cb.text, /isn(’|')t connected to an account here/);
  assert.doesNotMatch(cb.text, /role|guild/);
});

test('an account with Discord connected that lacks a service is told that, not to connect Discord', async () => {
  // Ada signs in with Discord at a service her account can't open
  discordUser = { id: '501', username: 'ada_dc', global_name: 'Ada on Discord' };
  node.accounts.update('human:local:ada', (a) => ({ ...a, scopes: [] }));
  const login = await get('/login?audience=tickets&via=discord');
  const cb = await get(`/oauth/callback?state=${new URL(login.location!).searchParams.get('state')}&code=x`);
  assert.equal(cb.status, 403);
  assert.match(cb.text, /signed in, but this account doesn’t have access/);
  assert.doesNotMatch(cb.text, /connect Discord/);
  node.accounts.update('human:local:ada', (a) => ({ ...a, scopes: ['members:member'] }));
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
