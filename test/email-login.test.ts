/**
 * Sign in by email, on the same terms as Google: an address on an account,
 * one an operator invited, an access code, or an audience open to newcomers.
 * A real HomeNode on a random port, the mail caught at the EmailSender seam.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HomeNode, type ServerConfig } from '../src/server.js';
import { PageCookies } from './helpers/cookies.js';
import { verifyToken, type Aid1Payload } from '../src/token.js';
import { hashPassword } from '../src/accounts.js';
import { EMAIL_SENT_MESSAGE } from '../src/human.js';
import type { EmailSender } from '../src/email.js';
import { emailKey } from '../src/google.js';

let closed: HomeNode; // nothing open to newcomers
let open: HomeNode; // `lobby` is
let base: string;
let openBase: string;
let ipSeq = 0;
const outbox: Array<{ to: string; subject: string; text: string }> = [];
const sender: EmailSender = { async send(to, subject, text) { outbox.push({ to, subject, text }); } };
const settle = () => new Promise((r) => setImmediate(r)); // the mail goes out after the answer
const mailTo = (to: string) => outbox.filter((m) => emailKey(m.to) === emailKey(to));
const lastCode = (to: string) => /\b(\d{6})\b/.exec(mailTo(to).at(-1)!.text)![1]!;

function makeNode(o: { open?: boolean; email?: boolean; cfg?: Partial<ServerConfig> } = {}): HomeNode {
  const dir = mkdtempSync(join(tmpdir(), 'hn-email-'));
  writeFileSync(join(dir, 'roles.json'), JSON.stringify({ guildId: 'g1', map: {} }));
  writeFileSync(join(dir, 'principals.json'), JSON.stringify({ principals: [] }));
  writeFileSync(join(dir, 'audiences.json'), JSON.stringify({
    docs: { redirect: 'https://docs.test/auth', requiredScopes: ['docs:use'] },
    lobby: { redirect: 'https://lobby.test/auth', requiredScopes: ['lobby:in'], ...(o.open ? { signup: {} } : {}) },
  }));
  return new HomeNode(
    { iss: 'id.test', publicUrl: 'https://id.test', bind: '127.0.0.1', port: 0, dataDir: dir, configDir: dir, ...o.cfg },
    o.email === false ? {} : { email: sender },
  );
}

before(async () => {
  closed = makeNode();
  base = `http://127.0.0.1:${await closed.start()}`;
  open = makeNode({ open: true });
  openBase = `http://127.0.0.1:${await open.start()}`;
});
after(() => { closed.stop(); open.stop(); });

const hdrs = (extra: Record<string, string> = {}) => ({ 'x-real-ip': `10.1.${ipSeq >> 8 & 255}.${ipSeq++ & 255}`, ...extra });
const pages = new PageCookies();
async function get(path: string, b = base, extra: Record<string, string> = {}) {
  const r = await fetch(b + path, { headers: hdrs({ ...pages.for(extra.authorization?.slice('Bearer '.length)), ...extra }), redirect: 'manual' });
  return { status: r.status, text: await r.text() };
}
async function post(path: string, body: unknown, o: { token?: string; ip?: string; b?: string } = {}) {
  const r = await fetch((o.b ?? base) + path, {
    method: 'POST', body: JSON.stringify(body),
    headers: hdrs({ 'content-type': 'application/json', ...(o.token ? { authorization: `Bearer ${o.token}` } : {}), ...pages.for(o.token), ...(o.ip ? { 'x-real-ip': o.ip } : {}) }),
  });
  const out = { status: r.status, body: (await r.json()) as Record<string, any> };
  pages.keep(out.body.redirect, r);
  return out;
}
async function loginState(audience: string, b = base): Promise<string> {
  const r = await get(`/login?audience=${audience}`, b);
  assert.equal(r.status, 200);
  return /"state":"([^"]+)"/.exec(r.text)![1]!;
}
const rawToken = (redirect: string) => /#token=(.+)$/.exec(redirect)![1]!;
function tokenFrom(redirect: string, aud: string, n = closed): Aid1Payload {
  const v = verifyToken(rawToken(redirect), { issuerId: n.issuer.id, iss: 'id.test', aud });
  assert.ok(v.ok, !v.ok ? v.reason : '');
  return v.payload;
}
/** Ask for a code (with an access code first, if given) and bring it back. */
async function emailLogin(email: string, audience: string, o: { b?: string; accessCode?: string } = {}) {
  const b = o.b ?? base;
  const state = await loginState(audience, b);
  if (o.accessCode) assert.equal((await post('/login/code', { state, code: o.accessCode }, { b })).status, 200);
  assert.equal((await post('/login/email/begin', { state, email }, { b })).status, 200);
  await settle();
  return post('/login/email/finish', { state, email, code: lastCode(email) }, { b });
}
const local = (n: HomeNode, username: string, extra: object = {}) =>
  n.accounts.add({ sub: `human:local:${username}`, username, scopes: ['docs:use'], createdAt: '2026-01-01T00:00:00Z', ...extra });

test('begin: the same answer whether or not the address has an account; a code goes only to one that does, at the address on file', async () => {
  local(closed, 'pat', { email: { address: 'Pat.Lee+x@gmail.com', verifiedAt: '2026-01-01T00:00:00Z' } });
  const state = await loginState('docs');
  const stranger = await post('/login/email/begin', { state, email: 'stranger@example.org' });
  assert.deepEqual(stranger, { status: 200, body: { ok: true, message: EMAIL_SENT_MESSAGE } });
  const known = await post('/login/email/begin', { state, email: 'patlee@gmail.com' });
  assert.deepEqual(known, stranger);
  await settle();
  assert.equal(mailTo('stranger@example.org').length, 0);
  assert.equal(mailTo('patlee@gmail.com').length, 1);
  assert.equal(outbox.at(-1)!.to, 'Pat.Lee+x@gmail.com');
  // wrong guesses look alike too, and don't use the live code up
  for (let i = 0; i < 6; i++) {
    const a = await post('/login/email/finish', { state, email: 'stranger@example.org', code: 'nope' });
    assert.deepEqual(await post('/login/email/finish', { state, email: 'patlee@gmail.com', code: 'nope' }), a);
    assert.deepEqual(a, { status: 401, body: { error: 'wrong or expired code' } });
  }
  const code = lastCode('patlee@gmail.com');
  const ok = await post('/login/email/finish', { state, email: 'patlee@gmail.com', code });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(tokenFrom(ok.body.redirect, 'docs').sub, 'human:local:pat');
  // once only
  assert.equal((await post('/login/email/finish', { state: await loginState('docs'), email: 'patlee@gmail.com', code })).status, 401);
  // not an address, a look-alike script, a dead page
  assert.equal((await post('/login/email/begin', { state, email: 'not-an-address' })).status, 400);
  assert.equal((await post('/login/email/begin', { state: await loginState('docs'), email: '\u212Aim@example.org' })).status, 400);
  assert.equal((await post('/login/email/begin', { state: 'nope', email: 'patlee@gmail.com' })).status, 400);
});

test('nothing open, no code: an unknown address gets no account', async () => {
  const n = closed.accounts.all().length;
  await post('/login/email/begin', { state: await loginState('lobby'), email: 'nobody@example.org' });
  await settle();
  assert.equal(mailTo('nobody@example.org').length, 0);
  assert.equal(closed.accounts.all().length, n);
});

test('invited by email: the first code claims the account; invited for Google: reading the mailbox claims that too', async () => {
  local(closed, 'ina', { email: { address: 'ina@work.example' } });
  local(closed, 'gus', { google: { email: 'gus@work.example' } });
  for (const who of ['ina', 'gus']) {
    const r = await emailLogin(`${who}@work.example`, 'docs');
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(tokenFrom(r.body.redirect, 'docs').sub, `human:local:${who}`);
    assert.ok(closed.accounts.byUsername(who)!.email!.verifiedAt);
  }
});

test('a disabled account is refused, claimed or only invited', async () => {
  local(closed, 'off', { email: { address: 'off@example.org', verifiedAt: '2026-01-01T00:00:00Z' }, disabled: true });
  local(closed, 'off2', { email: { address: 'off2@example.org' }, disabled: true });
  local(closed, 'off3', { google: { email: 'off3@example.org' }, disabled: true });
  for (const who of ['off', 'off2', 'off3']) {
    const r = await emailLogin(`${who}@example.org`, 'docs');
    assert.equal(r.status, 403, who);
    assert.match(r.body.error, /disabled/);
  }
  assert.equal(closed.accounts.byUsername('off3')!.email, undefined);
});

test('an access code signs a newcomer up by email, for its audiences only, and counts one use', async () => {
  const { code, record } = closed.codes.add({ label: 'team', audiences: ['docs'], scopes: ['docs:use'], maxUses: 1 });
  const r = await emailLogin('newbie@example.org', 'docs', { accessCode: code });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const p = tokenFrom(r.body.redirect, 'docs');
  assert.match(p.sub, /^human:email:[A-Za-z0-9_-]{12}$/);
  assert.equal(p.name, 'Newcomer'); // never the address
  assert.equal(closed.codes.byId(record.id)!.uses, 1);
  assert.equal((await emailLogin('newbie@example.org', 'docs')).status, 200); // later, without it
  assert.equal((await emailLogin('newbie@example.org', 'lobby')).status, 403);
  // a mailbox proven with nothing to let it in: told so, and no row is made
  const { code: second, record: rec2 } = closed.codes.add({ label: 'gone', audiences: ['docs'], scopes: ['docs:use'] });
  const state = await loginState('docs');
  await post('/login/code', { state, code: second });
  await post('/login/email/begin', { state, email: 'late@example.org' });
  await settle();
  const plain = await loginState('docs');
  const refused = await post('/login/email/finish', { state: plain, email: 'late@example.org', code: lastCode('late@example.org') });
  assert.equal(refused.status, 403);
  assert.match(refused.body.error, /no account here/);
  closed.codes.set(rec2.id, { revoked: true });
  const revoked = await post('/login/email/finish', { state, email: 'late@example.org', code: lastCode('late@example.org') });
  assert.equal(revoked.status, 403);
  assert.equal(closed.accounts.byEmail('late@example.org'), undefined);
});

test('someone without the access code can’t replace the live code of someone who has it', async () => {
  const { code } = closed.codes.add({ label: 'k', audiences: ['docs'], scopes: ['docs:use'] });
  const state = await loginState('docs');
  await post('/login/code', { state, code });
  await post('/login/email/begin', { state, email: 'held@example.org' });
  await settle();
  const live = lastCode('held@example.org');
  await post('/login/email/begin', { state: await loginState('docs'), email: 'held@example.org' });
  await settle();
  assert.equal(mailTo('held@example.org').length, 1); // nor have another one sent
  assert.equal((await post('/login/email/finish', { state, email: 'held@example.org', code: live })).status, 200);
});

test('an audience open to newcomers: anyone signs up by email, holding that audience’s scopes there and nothing elsewhere', async () => {
  const r = await emailLogin('Walk.In@example.org', 'lobby', { b: openBase });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const p = tokenFrom(r.body.redirect, 'lobby', open);
  assert.match(p.sub, /^human:email:/);
  assert.deepEqual(p.scopes, ['lobby:in']);
  assert.equal(open.accounts.bySub(p.sub)!.scopes, undefined);
  assert.equal((await emailLogin('walk.in@example.org', 'docs', { b: openBase })).status, 403);
  assert.equal(open.accounts.all().filter((a) => a.email).length, 1); // one mailbox, one account
  // the account page: a masked address that can't be removed, and a name of their own
  const token = rawToken((await emailLogin('walk.in@example.org', 'account', { b: openBase })).body.redirect);
  const me = JSON.parse((await get('/account/me', openBase, { authorization: `Bearer ${token}` })).text);
  assert.equal(me.email.address, 'W***@example.org');
  assert.equal(me.email.canUnlink, false);
  assert.equal((await post('/account/email/unlink', {}, { token, b: openBase })).status, 400);
  for (const name of ['a@b.co', 'admin', 'newcomer', 'x']) assert.equal((await post('/account/name', { name }, { token, b: openBase })).status, 400, name);
  assert.equal((await post('/account/name', { name: 'Wally' }, { token, b: openBase })).body.name, 'Wally');
});

test('an address that signs in with Google already: no second account by email', async () => {
  open.accounts.add({ sub: 'human:google:g77', google: { sub: 'g77', email: 'goo@example.org', linkedAt: '' }, createdAt: '' });
  const r = await emailLogin('goo@example.org', 'lobby', { b: openBase });
  assert.equal(r.status, 403);
  assert.match(r.body.error, /with Google/);
  assert.equal(open.accounts.byEmail('goo@example.org'), undefined);
});

test('ten wrong codes lock that source out for the address; its owner elsewhere still gets in', async () => {
  local(closed, 'lock', { email: { address: 'lock@example.org', verifiedAt: '2026-01-01T00:00:00Z' } });
  const state = await loginState('docs');
  await post('/login/email/begin', { state, email: 'lock@example.org' });
  await settle();
  const ip = '198.51.100.9';
  for (let i = 0; i < 10; i++) assert.equal((await post('/login/email/finish', { state, email: 'lock@example.org', code: 'x' }, { ip })).status, 401);
  const code = lastCode('lock@example.org');
  assert.equal((await post('/login/email/finish', { state, email: 'lock@example.org', code }, { ip })).status, 429);
  assert.equal((await post('/login/email/finish', { state, email: 'lock@example.org', code })).status, 200);
});

test('rate limits: three codes per address and ten per client address in ten minutes, known or not', async () => {
  const state = await loginState('docs');
  for (let i = 0; i < 3; i++) assert.equal((await post('/login/email/begin', { state, email: 'limit.me@example.org' })).status, 200);
  assert.equal((await post('/login/email/begin', { state, email: 'Limit.Me@example.org' })).status, 429);
  const ip = '203.0.113.77';
  for (let i = 0; i < 10; i++) assert.equal((await post('/login/email/begin', { state, email: `probe${i}@example.org` }, { ip })).status, 200);
  assert.equal((await post('/login/email/begin', { state, email: 'probe-x@example.org' }, { ip })).status, 429);
});

test('link an address under sign-in settings, sign in with it, remove it — but not the last way in', async () => {
  local(closed, 'dee', { password: await hashPassword('dee password 1') });
  local(closed, 'eve', { password: await hashPassword('eve password 1') });
  const signIn = async (u: string) => rawToken((await post('/login/password', { state: await loginState('account'), username: u, password: `${u} password 1` })).body.redirect);
  const token = await signIn('dee');
  const email = 'dee@example.org';
  assert.equal((await post('/account/email/begin', { email })).status, 401);
  assert.equal((await post('/account/email/begin', { email }, { token })).status, 200);
  await settle();
  // a link code signs nobody in
  assert.equal((await post('/login/email/finish', { state: await loginState('docs'), email, code: lastCode(email) })).status, 401);
  const typo = await post('/account/email/finish', { email, code: 'x' }, { token });
  assert.equal(typo.status, 400, '401 would clear the account page credential');
  assert.match(typo.body.error, /wrong or expired code/);
  const fin = await post('/account/email/finish', { email, code: lastCode(email) }, { token });
  assert.equal(fin.status, 200, JSON.stringify(fin.body));
  assert.equal(fin.body.email.address, 'd***@example.org');
  assert.equal(tokenFrom((await emailLogin(email, 'docs')).body.redirect, 'docs').sub, 'human:local:dee');
  // one address, one account
  const eve = await signIn('eve');
  await post('/account/email/begin', { email }, { token: eve });
  await settle();
  assert.equal((await post('/account/email/finish', { email, code: lastCode(email) }, { token: eve })).status, 409);
  assert.equal((await post('/account/email/unlink', {}, { token })).status, 200);
  assert.equal(closed.accounts.byUsername('dee')!.email, undefined);
  closed.accounts.update('human:local:eve', (a) => { const { password: _p, ...rest } = a; return { ...rest, email: { address: 'eve@example.org', verifiedAt: '2026-01-01T00:00:00Z' } }; });
  const last = await post('/account/email/unlink', {}, { token: eve });
  assert.equal(last.status, 400);
  assert.match(last.body.error, /only way/);
  closed.accounts.update('human:local:eve', a => ({ ...a, google: { sub: 'g-eve', email: 'eve@example.org' } }));
  assert.equal((await post('/account/email/unlink', {}, { token: eve })).status, 400, 'Google sign-in is off here');
  assert.equal(closed.accounts.byUsername('eve')!.email!.address, 'eve@example.org');
});

test('the sign-in page: the method, its prefill, and the newcomers’ hint only where one can sign up', async () => {
  const page = await get('/login?audience=docs');
  assert.match(page.text, /Email me a sign-in code/);
  assert.match(page.text, /const prefill = "";/);
  assert.doesNotMatch(page.text, /New here\?/);
  assert.match((await get('/login?audience=lobby', openBase)).text, /New here\? Enter your email address/);
  assert.match((await get('/login?audience=docs&email=' + encodeURIComponent('Pat+1@example.org'))).text, /const prefill = "Pat\+1@example\.org";/);
  const junk = await get('/login?audience=docs&email=' + encodeURIComponent('</script><script>alert(1)</script>'));
  assert.match(junk.text, /const prefill = "";/);
  assert.doesNotMatch(junk.text, /alert\(1\)/);
});

test('no EMAIL_PROVIDER: the method is hidden and its routes are off; a half-set or unsafe one refuses to start', async () => {
  const n = makeNode({ email: false, open: true });
  const b = `http://127.0.0.1:${await n.start()}`;
  try {
    const page = await get('/login?audience=lobby&email=a%40b.co', b);
    assert.doesNotMatch(page.text, /Email me a sign-in code|a@b\.co/);
    const state = await loginState('lobby', b);
    assert.equal((await post('/login/email/begin', { state, email: 'a@b.co' }, { b })).status, 404);
    assert.equal((await post('/login/email/finish', { state, email: 'a@b.co', code: '123456' }, { b })).status, 404);
  } finally {
    n.stop();
  }
  assert.throws(() => makeNode({ email: false, cfg: { emailProvider: 'resend' } }), /RESEND_API_KEY/);
  assert.throws(() => makeNode({ email: false, cfg: { emailProvider: 'log' } }), /not for a public https/);
});

test('claiming a Google invitation by email consumes it, and unlinking cannot revive it', async () => {
  const email = 'claim@example.org';
  local(closed, 'claim', { google: { email }, password: await hashPassword('a password for claim') });
  const login = await emailLogin(email, 'account');
  assert.equal(login.status, 200);
  assert.equal(closed.accounts.byGoogleInvite(email), undefined);
  const token = rawToken(login.body.redirect);
  assert.equal((await post('/account/email/unlink', {}, { token })).status, 200);
  assert.equal(closed.accounts.byEmail(email), undefined);
  const sent = mailTo(email).length;
  await post('/login/email/begin', { state: await loginState('account'), email });
  await settle();
  assert.equal(mailTo(email).length, sent, 'closed node no longer offers this address a sign-in');
});

test('an email link cannot take another account’s Google address, and removing email preserves a real Google link', async () => {
  const email = 'keeper@gmail.com';
  const password = 'the common fixture password';
  local(closed, 'keeper', { google: { email, sub: 'g-keeper' }, password: await hashPassword(password) });
  local(closed, 'visitor', { password: await hashPassword(password) });
  for (const username of ['visitor', 'keeper']) {
    const login = await post('/login/password', { state: await loginState('account'), username, password });
    const token = rawToken(login.body.redirect);
    const alias = 'kee.per+hello@googlemail.com';
    assert.equal((await post('/account/email/begin', { email: alias }, { token })).status, 200);
    await settle();
    const finish = await post('/account/email/finish', { email: alias, code: lastCode(alias) }, { token });
    if (username === 'visitor') {
      assert.equal(finish.status, 409);
      assert.equal(closed.accounts.byEmail(email), undefined);
    } else {
      assert.equal(finish.status, 200);
      assert.equal((await post('/account/email/unlink', {}, { token })).status, 200);
      assert.equal(closed.accounts.byGoogle('g-keeper')?.username, username);
    }
  }
});

for (const failure of ['account', 'code']) {
  test(`one-use email signup can retry a failed ${failure} write without a lost use or an uncommitted grant`, async () => {
    const node = makeNode();
    const b = `http://127.0.0.1:${await node.start()}`;
    try {
      const email = `retry-${failure}@example.org`;
      const { code, record } = node.codes.add({ audiences: ['docs'], scopes: ['docs:use'], label: 'one seat', maxUses: 1 });
      const state = await loginState('docs', b);
      assert.equal((await post('/login/code', { state, code }, { b })).status, 200);
      assert.equal((await post('/login/email/begin', { state, email }, { b })).status, 200);
      await settle();
      const body = { state, email, code: lastCode(email) };
      const store = ((failure === 'account' ? node.accounts : node.codes) as unknown as { store: { set(v: unknown): void } }).store;
      const original = store.set;
      store.set = () => { throw new Error('temporary write failure'); };
      try {
        assert.equal((await post('/login/email/finish', body, { b })).status, 409);
      } finally {
        store.set = original;
      }
      assert.equal(node.codes.byId(record.id)!.uses, 0);
      const pending = node.accounts.byEmail(email);
      if (failure === 'account') assert.equal(pending, undefined);
      else {
        assert.ok(pending, 'the first write saved a stable subject');
        assert.equal(node.codes.grantFor(pending, 'docs'), null);
        // A fresh process must not treat that row as a completed signup.
        node.audiences.set({ ...node.audiences.get(), members: { redirect: 'https://members.test/auth', accounts: {} } });
        const reopened = new HomeNode(node.cfg, { email: sender });
        const other = `http://127.0.0.1:${await reopened.start()}`;
        try {
          assert.equal((await emailLogin(email, 'members', { b: other })).status, 403);
          assert.equal((await emailLogin(email, 'account', { b: other })).status, 403);
        } finally {
          reopened.stop();
        }
      }
      const retry = await post('/login/email/finish', body, { b });
      assert.equal(retry.status, 200);
      const account = node.accounts.byEmail(email)!;
      if (pending) assert.equal(account.sub, pending.sub);
      assert.deepEqual(tokenFrom(retry.body.redirect, 'docs', node).scopes, ['docs:use']);
      assert.equal(node.accounts.all().length, 1);
      assert.equal(account.codes?.length, 1);
      const saved = node.codes.byId(record.id)!;
      assert.equal(saved.uses, 1);
      assert.deepEqual(saved.redeemed.map(r => r.sub), [account.sub]);
      if (pending) {
        node.codes.set(record.id, { revoked: true });
        assert.equal((await emailLogin(email, 'members', { b })).status, 200, 'revoking access does not undo a completed signup');
        assert.equal((await emailLogin(email, 'docs', { b })).status, 403);
      }
    } finally {
      node.stop();
    }
  });
}
