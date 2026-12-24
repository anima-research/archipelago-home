/** `accounts` in audiences.json: a service that keeps its own permissions admits everyone with an account here, and nobody else. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HomeNode } from '../src/server.js';
import { hashPassword } from '../src/accounts.js';
import { accountsGrant, anyOpen, audiencesStore } from '../src/stores.js';

const AUD = {
  people: { redirect: 'https://people.test/auth', accounts: { scopes: ['people:use'] } },
  docs: { redirect: 'https://docs.test/auth', requiredScopes: ['docs:use'] },
  plain: { redirect: 'https://plain.test/auth' },
};

test('an account with no scopes gets in where accounts are enough, and nowhere else', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'hn-accounts-aud-'));
  writeFileSync(join(dir, 'audiences.json'), JSON.stringify(AUD));
  const node = new HomeNode({ iss: 'id.test', publicUrl: 'https://id.test', bind: '127.0.0.1', port: 0, dataDir: dir, configDir: dir });
  const base = `http://127.0.0.1:${await node.start()}`, h = { 'x-real-ip': '198.51.100.61', 'content-type': 'application/json' };
  try {
    const password = await hashPassword('a long password 1');
    for (const [n, extra] of [['new', {}], ['doc', { scopes: ['docs:use'] }], ['held', { withhold: ['people:use'] }], ['gone', { disabled: true }]] as const)
      node.accounts.add({ sub: `human:local:${n}`, username: n, password, createdAt: '', ...extra } as never);
    const go = async (username: string, audience: string) => {
      const state = /"state":"([^"]+)"/.exec(await (await fetch(`${base}/login?audience=${audience}`, { headers: h })).text())![1]!;
      const r = await fetch(`${base}/login/password`, { method: 'POST', headers: h, body: JSON.stringify({ state, username, password: 'a long password 1' }) });
      const b = await r.json() as { redirect?: string };
      const t = b.redirect?.split('#token=')[1];
      return { status: r.status, scopes: t ? (JSON.parse(Buffer.from(t.split('.').at(-2)!, 'base64url').toString()) as { scopes: string[] }).scopes : null };
    };
    assert.deepEqual(await go('new', 'people'), { status: 200, scopes: ['people:use'] });
    assert.deepEqual((await go('doc', 'people')).scopes!.sort(), ['docs:use', 'people:use']);
    assert.deepEqual((await go('doc', 'docs')).scopes, ['docs:use'], 'it rides in no other token');
    for (const [who, where] of [['new', 'docs'], ['new', 'plain'], ['held', 'people'], ['gone', 'people'], ['nobody', 'people']] as const)
      assert.notEqual((await go(who, where)).status, 200, `${who} at ${where}`);
  } finally {
    node.stop();
  }
});

test('it opens nothing to newcomers, never applies to the node’s own pages, and a malformed one is refused', () => {
  assert.equal(anyOpen(AUD), false);
  assert.equal(accountsGrant(AUD, 'people', false), null);
  assert.equal(accountsGrant({ console: { redirect: 'https://x.test', accounts: {} } }, 'console', true), null);
  const f = join(mkdtempSync(join(tmpdir(), 'hn-aud-')), 'audiences.json');
  for (const accounts of [true, [], null, { scopes: 'x' }, { scopes: [7] }]) {
    writeFileSync(f, JSON.stringify({ people: { redirect: 'https://people.test/auth', accounts } }));
    assert.deepEqual(audiencesStore(f).get(), {}, JSON.stringify(accounts));
  }
});
