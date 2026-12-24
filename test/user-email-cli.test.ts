/** `hn user … --email`: an operator's invitation by address, through the real CLI. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AccountStore } from '../src/accounts.js';
import { tsArgs } from './helpers/runtime.js';

test('hn user add/set --email: no setup link, one account per address, and an email identity keeps its address', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hn-email-cli-'));
  const hn = (...args: string[]) => {
    const r = spawnSync(process.execPath, [...tsArgs, 'src/cli.ts', ...args], {
      encoding: 'utf8', env: { ...process.env, HN_DATA_DIR: dir, HN_CONFIG_DIR: dir, HN_DOMAIN: 'id.test' },
    });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const row = (u: string) => new AccountStore(join(dir, 'accounts.json')).byUsername(u)!;

  const add = hn('user', 'add', 'cyd', '--email', 'Cy@example.org', '--scopes', 'docs:use');
  assert.equal(add.code, 0, add.out);
  assert.match(add.out, /login\?audience=account&email=Cy%40example\.org/);
  assert.doesNotMatch(add.out, /setup#code/);
  assert.deepEqual(row('cyd').email, { address: 'Cy@example.org' });
  assert.equal(row('cyd').setup, undefined);
  assert.match(hn('user', 'ls').out, /email:Cy@example\.org\(invited\)/);

  assert.match(hn('user', 'add', 'cyd2', '--email', 'cy@EXAMPLE.org').out, /already on an account: human:local:cyd/);
  assert.equal(row('cyd2'), undefined);
  const google = hn('user', 'add', 'cyd2', '--google', 'cy@EXAMPLE.org');
  assert.notEqual(google.code, 0);
  assert.match(google.out, /human:local:cyd \(email\)/);
  assert.equal(row('cyd2'), undefined);
  assert.equal(hn('user', 'add', 'kim', '--google', 'k.im+notes@gmail.com').code, 0);
  assert.notEqual(hn('user', 'set', 'kim', '--google', 'CY@example.org').code, 0);
  assert.notEqual(hn('user', 'set', 'cyd', '--email', 'kim@googlemail.com').code, 0);
  assert.equal(row('kim').google?.email, 'k.im+notes@gmail.com');
  assert.equal(row('cyd').email?.address, 'Cy@example.org');
  assert.notEqual(hn('user', 'add', 'bad', '--email', 'nope').code, 0);

  assert.equal(hn('user', 'set', 'cyd', '--email', 'cy@new.example').code, 0);
  assert.deepEqual(row('cyd').email, { address: 'cy@new.example' });
  assert.equal(hn('user', 'set', 'cyd', '--email', 'none').code, 0);
  assert.equal(row('cyd').email, undefined);
  assert.deepEqual(row('cyd').scopes, ['docs:use']);

  new AccountStore(join(dir, 'accounts.json')).add({ sub: 'human:email:abc', email: { address: 'e@example.org', verifiedAt: '' }, createdAt: '' });
  assert.match(hn('user', 'set', 'human:email:abc', '--email', 'other@example.org').out, /IS an email identity/);
});
