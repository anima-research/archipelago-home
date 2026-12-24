/**
 * Sign-in sessions: sign in once here, then the node's own account page opens
 * straight away and any other service is one click ("Continue as …"); a
 * disabled account, or signing out, ends it.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HomeNode } from '../src/server.js';
import { SessionStore } from '../src/sessions.js';
import { cookieHeader, SESSION } from './helpers/cookies.js';
import { hashPassword } from '../src/accounts.js';
import { verifyToken } from '../src/token.js';

let node: HomeNode;
let base: string;
let dir: string;
let ipSeq = 0;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'hn-sessions-'));
  writeFileSync(join(dir, 'principals.json'), JSON.stringify({ principals: [] }));
  writeFileSync(join(dir, 'audiences.json'), JSON.stringify({ shop: { redirect: 'https://shop.test/signin', name: 'Shop' } }));
  node = new HomeNode({ iss: 'id.test', publicUrl: 'https://id.test', bind: '127.0.0.1', port: 0, dataDir: dir, configDir: dir }, {});
  base = `http://127.0.0.1:${await node.start()}`;
  await node.accounts.add({ sub: 'human:local:ada', username: 'ada', name: 'Ada', password: await hashPassword('ada password 1'), scopes: ['members:member'], createdAt: '' });
});
after(() => node.stop());

const hdrs = (extra: Record<string, string> = {}) => ({ 'x-real-ip': `10.5.${ipSeq >> 8 & 255}.${ipSeq++ & 255}`, ...extra });
const get = async (path: string, cookie = '') => {
  const r = await fetch(base + path, { headers: hdrs(cookie ? { cookie } : {}), redirect: 'manual' });
  return { status: r.status, location: r.headers.get('location'), page: cookieHeader(r), text: await r.text() };
};
async function post(path: string, body: unknown, extra: Record<string, string> = {}) {
  const r = await fetch(base + path, { method: 'POST', body: JSON.stringify(body), headers: hdrs({ 'content-type': 'application/json', ...extra }) });
  return { status: r.status, setCookie: r.headers.getSetCookie(), body: (await r.json()) as Record<string, any> };
}
const stateOf = (html: string) => /"state":"([^"]+)"/.exec(html)![1]!;
const tokenIn = (redirect: string, aud: string) => {
  const v = verifyToken(/#token=(.+)$/.exec(redirect)![1]!, { issuerId: node.issuer.id, iss: 'id.test', aud });
  assert.ok(v.ok);
  return v.payload;
};
async function signInWithPassword(audience: string) {
  const r = await post('/login/password', { state: stateOf((await get(`/login?audience=${audience}`)).text), username: 'ada', password: 'ada password 1' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r;
}

test('a sign-in starts a session: an HttpOnly cookie, stored only as a hash', async () => {
  const r = await signInWithPassword('shop');
  const c = r.setCookie.find((x) => x.startsWith(SESSION))!;
  assert.match(c, /; Path=\/; Max-Age=2592000; HttpOnly; SameSite=Lax; Secure$/);
  const value = c.split(';')[0]!.slice(SESSION.length);
  assert.ok(value.length >= 40);
  const stored = readFileSync(join(dir, 'sessions.json'), 'utf8');
  assert.ok(!stored.includes(value), 'the cookie value is not stored');
  assert.equal(node.sessions.all().at(-1)!.sub, 'human:local:ada');
});

test('with a session: the account page opens straight away; another service is one click; "use another account" skips it', async () => {
  const r = await signInWithPassword('shop');
  const cookie = r.setCookie.find((x) => x.startsWith(SESSION))!.split(';')[0]!;
  // the node's own account page: straight in
  const acct = await get('/login?audience=account', cookie);
  assert.equal(acct.status, 302);
  assert.equal(tokenIn(acct.location!, 'account').sub, 'human:local:ada');
  // and that page's token works, in this browser only: the session's way in sets the page cookie too
  const bearer = { authorization: `Bearer ${/#token=(.+)$/.exec(acct.location!)![1]!}` };
  assert.equal((await fetch(`${base}/account/me`, { headers: hdrs({ ...bearer, cookie: `${cookie}; ${acct.page}` }) })).status, 200);
  assert.equal((await fetch(`${base}/account/me`, { headers: hdrs({ ...bearer, cookie }) })).status, 401);
  // another service: "Continue as", one POST
  const page = await get('/login?audience=shop', cookie);
  assert.equal(page.status, 200);
  assert.match(page.text, /Continue as Ada/);
  const cont = await post('/login/session', { state: stateOf(page.text) }, { cookie });
  assert.equal(cont.status, 200, JSON.stringify(cont.body));
  assert.ok(cont.body.redirect.startsWith('https://shop.test/signin#token='));
  assert.equal(tokenIn(cont.body.redirect, 'shop').sub, 'human:local:ada');
  // the state is spent, and without the cookie there's nothing to continue as
  assert.equal((await post('/login/session', { state: stateOf(page.text) }, { cookie })).status, 400);
  assert.equal((await post('/login/session', { state: stateOf((await get('/login?audience=shop')).text) })).status, 401);
  assert.doesNotMatch((await get('/login?audience=shop&switch=1', cookie)).text, /Continue as/);
  assert.equal((await get('/login?audience=account&switch=1', cookie)).status, 200);
});

test('signing in to the account page keeps both cookies: the session and the page’s own', async () => {
  const r = await signInWithPassword('account');
  assert.deepEqual(r.setCookie.map((c) => c.split('=')[0]).sort(), ['__Host-hn_account', '__Host-hn_session']);
  const page = r.setCookie.find(c => c.startsWith('__Host-hn_account='))!;
  assert.equal(page.split(';')[0], '__Host-hn_account=' + tokenIn(r.body.redirect, 'account').jti);
  assert.match(page, /; HttpOnly; SameSite=Strict; Secure$/);
  assert.ok(!r.setCookie.join('').includes(r.body.redirect.split('#token=')[1]));
});

test('Continue as is bound to the account and the exact session that saw the page', async () => {
  const ada = await signInWithPassword('shop');
  const first = ada.setCookie.find(x => x.startsWith(SESSION))!.split(';')[0]!;
  const page = await get('/login?audience=shop', first);
  assert.match(page.text, /Continue as Ada/);
  const state = stateOf(page.text);
  node.accounts.add({ sub: 'human:local:bea', username: 'bea', scopes: ['members:member'], createdAt: '' });
  for (const sub of ['human:local:bea', 'human:local:ada']) {
    const cookie = SESSION + node.sessions.create(sub, 'test').value;
    const r = await post('/login/session', { state }, { cookie });
    assert.equal(r.status, 409);
    assert.equal(r.body.redirect, undefined);
  }
  const other = stateOf((await get('/login?audience=shop&switch=1', first)).text);
  assert.equal((await post('/login/session', { state: other }, { cookie: first })).status, 409);
});

test('a confirmation also sees a sign-out saved by a second process', async () => {
  const { value } = node.sessions.create('human:local:ada', 'test');
  const cookie = SESSION + value;
  const state = stateOf((await get('/login?audience=shop', cookie)).text);
  new SessionStore(join(dir, 'sessions.json')).end(value);
  assert.equal((await post('/login/session', { state }, { cookie })).status, 401);
  assert.equal(node.sessions.find(value), undefined);
});

test('a disabled account’s session stops working; signing out ends it', async () => {
  const r = await signInWithPassword('shop');
  const cookie = r.setCookie.find((x) => x.startsWith(SESSION))!.split(';')[0]!;
  node.accounts.update('human:local:ada', (a) => ({ ...a, disabled: true }));
  assert.equal((await get('/login?audience=account', cookie)).status, 200, 'no straight-in');
  const page = await get('/login?audience=shop', cookie);
  assert.doesNotMatch(page.text, /Continue as/);
  assert.equal((await post('/login/session', { state: stateOf(page.text) }, { cookie })).status, 401);
  node.accounts.update('human:local:ada', (a) => { const { disabled: _d, ...rest } = a; return rest; });

  const acct = await get('/login?audience=account', cookie);
  const accountToken = /#token=(.+)$/.exec(acct.location!)![1]!;
  const out = await post('/account/signout', {}, { cookie: `${cookie}; ${acct.page}`, authorization: `Bearer ${accountToken}` });
  assert.equal(out.status, 200);
  assert.match(out.setCookie.find((x) => x.startsWith(SESSION))!, /^__Host-hn_session=; Path=\/; Max-Age=0;/);
  assert.equal((await get('/login?audience=account', cookie)).status, 200, 'signed out: the sign-in page again');
});
