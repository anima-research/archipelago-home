/**
 * The account page handles credentials and shows data other people wrote
 * (invite labels, agent and account names, audiences): the headers it is sent
 * with, and that its script puts none of that data on the page as markup.
 * The old console address is a static page that points here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { HomeNode } from '../src/server.js';
import { loginPage } from '../src/pages.js';

/** The generated shell has one inline script with a nonce. */
function pageScript(html: string): string {
  const tag = html.indexOf('<script nonce="');
  const start = html.indexOf('>', tag);
  const end = html.indexOf('</script>', start);
  assert.ok(tag >= 0 && start > tag && end > start);
  return html.slice(start + 1, end);
}

function makeNode(iss = 'id.test') {
  const dir = mkdtempSync(join(tmpdir(), 'hn-acct-page-'));
  writeFileSync(join(dir, 'principals.json'), JSON.stringify({ principals: [] }));
  writeFileSync(join(dir, 'audiences.json'), JSON.stringify({ eidoverse: { redirect: 'https://worlds.test/auth' } }));
  return new HomeNode({ iss, publicUrl: 'https://id.test', bind: '127.0.0.1', port: 0, dataDir: dir, configDir: dir });
}
const from = { headers: { 'x-real-ip': '198.51.100.50' } };

test('/account and /account/setup send the credential-page CSP with a fresh script nonce; titles are escaped, on the old console page too', async () => {
  const node = makeNode('id.test</title><x>&"');
  const base = `http://127.0.0.1:${await node.start()}`;
  try {
    const nonces = new Set<string>();
    for (const path of ['/account', '/account/setup', '/account']) {
      const r = await fetch(base + path, from);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(r.headers.get('cache-control'), 'no-store');
      const csp = r.headers.get('content-security-policy') ?? '';
      const nonce = /script-src 'nonce-([A-Za-z0-9+/=]+)'/.exec(csp)?.[1];
      assert.ok(nonce, `missing script nonce in CSP: ${csp}`);
      nonces.add(nonce);
      assert.equal(csp, `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; img-src 'self' data:; ` +
        `connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`);
      const body = await r.text();
      assert.ok(body.includes(`<script nonce="${nonce}">`), 'the script tag carries the response nonce');
      assert.ok(!body.includes('<x>'), path);
      assert.ok(body.includes('&lt;/title&gt;&lt;x&gt;&amp;&quot;'), path);
    }
    assert.equal(nonces.size, 3);
    const old = await (await fetch(`${base}/console`, from)).text();
    assert.ok(!old.includes('<x>') && !old.includes('<script'));
    assert.match(old, /href="\/login\?audience=account"/);
  } finally {
    node.stop();
  }
});

test('the account page’s script escapes every field it renders: the person’s own, invites, and all three admin lists', async () => {
  const node = makeNode();
  const base = `http://127.0.0.1:${await node.start()}`;
  let html: string;
  try {
    html = await (await fetch(`${base}/account`, from)).text();
  } finally {
    node.stop();
  }
  const script = pageScript(html);

  // Every string is hostile, and names its own field so a miss says which.
  const seen: string[] = [];
  const x = (field: string) => { const s = `<i data-x="${field}">'&`; seen.push(field); return s; };
  const day = '2026-11-30T00:00:00Z';
  const me = {
    sub: x('me.sub'), name: x('me.name'), exp: Date.parse(day) / 1000, username: x('me.username'), hasPassword: true, totp: null,
    passkeys: [{ id: x('passkey.id'), name: x('passkey.name'), createdAt: day, lastUsedAt: null }],
    discord: { id: '1', name: x('discord.name'), canUnlink: true }, canLinkDiscord: false,
    google: { email: x('google.email'), linked: true }, canLinkGoogle: false,
    email: { address: x('email.address'), since: day, canUnlink: true }, canLinkEmail: false, nameEditable: true,
    invites: { canAnchor: true, agentsMd: x('invites.agentsMd') }, admin: true,
    codes: [{ label: x('code.label'), audiences: [x('code.audience')], at: day }], scopes: [],
    open: [{ url: x('open.url'), host: x('open.host') }],
  };
  const replies: Record<string, unknown> = {
    '/account/me': me,
    '/account/invites/list': { invites: [
      { code: x('invite.code'), label: x('invite.label'), status: x('invite.status'), expiresAt: day },
      { code: 'inv_1', status: 'claimed', agent: { name: x('invite.agent.name'), sub: x('invite.agent.sub') } },
      { code: x('invite.withdraw'), status: 'unclaimed' },
    ] },
    '/account/admin/audiences': { audiences: { [x('aud.id')]: {
      name: x('aud.name'), description: x('aud.description'), url: x('aud.url'), redirect: x('aud.redirect'), api: x('aud.api'), mcpl: x('aud.mcpl'), requiredScopes: [x('aud.scope')],
    } } },
    '/account/admin/people': { people: [{ sub: x('person.sub'), name: x('person.name'), signIn: [x('person.signIn')], scopes: [x('person.scope')], createdAt: day }] },
    '/account/admin/agents': { agents: [{ sub: x('agent.sub'), name: x('agent.name'), tier: x('agent.tier'), sponsor: x('agent.sponsor'), scopes: [x('agent.scope')] }] },
  };

  const els = new Map<string, Record<string, unknown>>();
  const el = (id: string) => {
    if (!els.has(id)) els.set(id, { innerHTML: '', textContent: '', className: '', value: '', checked: false, querySelectorAll: () => [], querySelector: () => null, addEventListener: () => {} });
    return els.get(id)!;
  };
  vm.runInNewContext(script, {
    URLSearchParams, Date, Uint8Array, btoa, atob, setTimeout, clearTimeout, console,
    location: { hash: '#token=t', replace: () => {}, assign: () => {} },
    history: { replaceState: () => {} }, navigator: {}, window: {},
    document: { getElementById: el, querySelectorAll: () => [], querySelector: () => null, addEventListener: () => {} },
    fetch: async (path: string) => ({ status: path in replies ? 200 : 404, json: async () => replies[path] ?? {} }),
  });
  for (let i = 0; i < 50 && !String(el('adm-agents').innerHTML).includes('agent.sub'); i++) await new Promise((r) => setTimeout(r, 10));

  const shown = [...els.values()].map((e) => String(e.innerHTML)).join('\n');
  assert.ok(!shown.includes('<i data-x='), `unescaped: ${/<i data-x="([^"]+)/.exec(shown)?.[1]}`);
  assert.ok(!/data-x="/.test(shown), 'a quote got through');
  const missing = seen.filter((f) => !shown.includes(`&lt;i data-x=&quot;${f}&quot;&gt;&#39;&amp;`));
  assert.deepEqual(missing, [], 'fields this test meant to see rendered');
});

for (const valid of [true, false]) {
  test(`Continue waits for a shared access code (${valid ? 'accepted' : 'refused'})`, async () => {
    const html = loginPage({
      iss: 'id.test', site: {}, audience: 'docs', continueAs: 'Ada', state: 'pending',
      nonce: 'test', email: true, discord: false, google: false,
    });
    assert.ok(html.includes('id="code-ok"'));
    assert.ok(html.indexOf('id="code-ok"') < html.indexOf('id="step1" hidden'));
    const els = new Map<string, any>();
    const el = (id: string) => {
      if (!els.has(id)) els.set(id, { focus() {}, hidden: false });
      return els.get(id)!;
    };
    let resolve!: () => void;
    const checked = new Promise<void>(r => { resolve = r; });
    const paths: string[] = [];
    vm.runInNewContext(pageScript(html), {
      URLSearchParams, window: {}, navigator: {}, document: { getElementById: el, querySelectorAll: () => [] },
      history: { replaceState() {} }, location: { hash: '#code=team', assign() {} },
      fetch: async (path: string) => {
        paths.push(path);
        if (path === '/login/code') await checked;
        return { status: valid ? 200 : 400, json: async () => valid ? { label: 'Team', audiences: ['docs'] } : { error: 'invalid code' } };
      },
    });
    const click = el('cont-go').onclick();
    await new Promise(r => setImmediate(r));
    assert.deepEqual(paths, ['/login/code']);
    resolve();
    await click;
    assert.deepEqual(paths, valid ? ['/login/code', '/login/session'] : ['/login/code']);
    if (!valid) assert.equal(el('cont-go').disabled, false);
    assert.equal(el('switch-account').hash, 'code=team');
  });
}
