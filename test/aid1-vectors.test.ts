import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';

import { fingerprintOfPrivate, generateKey } from '../src/keys.js';
import {
  DEFAULT_JTI_MAX_ENTRIES,
  JtiCache,
  mintToken,
  verifyToken,
  type Aid1Payload,
} from '../src/token.js';

// RFC 8032 §7.1 Test Vector 1 seed (32 bytes) wrapped in PKCS#8 DER.
// Ed25519 signing is deterministic, yielding byte-for-byte reproducible golden vectors.
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const RFC8032_SEED_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const GOLDEN_PRIVATE_KEY = createPrivateKey({
  key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(RFC8032_SEED_HEX, 'hex')]),
  format: 'der',
  type: 'pkcs8',
});
const GOLDEN_ISSUER_ID = 'ed25519:11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';

const GOLDEN_PAYLOAD: Aid1Payload = {
  v: 1,
  iss: 'id.animalabs.ai',
  sub: 'agent:sol@animalabs.ai',
  kind: 'agent',
  name: 'Sol',
  aud: 'eidoverse',
  scopes: ['worlds:join', 'worlds:speak'],
  claims: { tier: 'resident' },
  iat: 1767225600,
  exp: 1767229200,
  jti: 'golden-jti-0001',
};

const GOLDEN_TOKEN =
  'aid1.eyJ2IjoxLCJpc3MiOiJpZC5hbmltYWxhYnMuYWkiLCJzdWIiOiJhZ2VudDpzb2xAYW5pbWFsYWJzLmFpIiwia2luZCI6ImFnZW50IiwibmFtZSI6IlNvbCIsImF1ZCI6ImVpZG92ZXJzZSIsInNjb3BlcyI6WyJ3b3JsZHM6am9pbiIsIndvcmxkczpzcGVhayJdLCJjbGFpbXMiOnsidGllciI6InJlc2lkZW50In0sImlhdCI6MTc2NzIyNTYwMCwiZXhwIjoxNzY3MjI5MjAwLCJqdGkiOiJnb2xkZW4tanRpLTAwMDEifQ.BdAl7Ymawq0jftZ2wwzb8HGa8SY8U3CQTBE4nv2RRQou2OqbMp7LD4z3CcPZohK-X6Bx6ZJ_YiZ66q6IahhXAQ';

const VALID_NOW_MS = 1767225700_000;
const GOLDEN_OPTS = {
  issuerId: GOLDEN_ISSUER_ID,
  iss: 'id.animalabs.ai',
  aud: 'eidoverse',
  nowMs: VALID_NOW_MS,
};

test('golden aid1 Ed25519 vector: deterministic sign matches frozen wire token and verifies cleanly', () => {
  assert.equal(fingerprintOfPrivate(GOLDEN_PRIVATE_KEY), GOLDEN_ISSUER_ID);
  assert.equal(mintToken(GOLDEN_PRIVATE_KEY, GOLDEN_PAYLOAD), GOLDEN_TOKEN);

  const res = verifyToken(GOLDEN_TOKEN, {
    ...GOLDEN_OPTS,
    requireScopes: ['worlds:join', 'worlds:speak'],
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.deepEqual(res.payload, GOLDEN_PAYLOAD);
  }
});

test('golden aid1 vector: expired token (at and after exp) is rejected', () => {
  const atExp = verifyToken(GOLDEN_TOKEN, { ...GOLDEN_OPTS, nowMs: GOLDEN_PAYLOAD.exp * 1000 });
  assert.deepEqual(atExp, { ok: false, reason: 'expired' });

  const afterExp = verifyToken(GOLDEN_TOKEN, { ...GOLDEN_OPTS, nowMs: (GOLDEN_PAYLOAD.exp + 1) * 1000 });
  assert.deepEqual(afterExp, { ok: false, reason: 'expired' });
});

test('golden aid1 vector: iat far in the future is rejected', () => {
  const res = verifyToken(GOLDEN_TOKEN, { ...GOLDEN_OPTS, nowMs: (GOLDEN_PAYLOAD.iat - 301) * 1000 });
  assert.deepEqual(res, { ok: false, reason: 'iat in the future' });
});

test('golden aid1 vector: wrong audience and wrong issuer are rejected', () => {
  const wrongAud = verifyToken(GOLDEN_TOKEN, { ...GOLDEN_OPTS, aud: 'portal' });
  assert.equal(wrongAud.ok, false);
  if (!wrongAud.ok) assert.match(wrongAud.reason, /audience mismatch/);

  const wrongIss = verifyToken(GOLDEN_TOKEN, { ...GOLDEN_OPTS, iss: 'id.untrusted.example' });
  assert.equal(wrongIss.ok, false);
  if (!wrongIss.ok) assert.match(wrongIss.reason, /issuer mismatch/);
});

test('golden aid1 vector: tampered payload is rejected before payload acceptance', () => {
  const [prefix, seg, sig] = GOLDEN_TOKEN.split('.') as [string, string, string];
  const mutated = { ...GOLDEN_PAYLOAD, scopes: ['worlds:join', 'worlds:admin'] };
  const tamperedSeg = Buffer.from(JSON.stringify(mutated), 'utf8').toString('base64url');
  const tampered = `${prefix}.${tamperedSeg}.${sig}`;

  const res = verifyToken(tampered, GOLDEN_OPTS);
  assert.deepEqual(res, { ok: false, reason: 'signature verify failed' });
});

test('golden aid1 vector: bad signature (flipped byte, truncated, wrong key) is rejected', () => {
  const [prefix, seg, sig] = GOLDEN_TOKEN.split('.') as [string, string, string];
  const sigBytes = Buffer.from(sig, 'base64url');
  sigBytes[0] = sigBytes[0]! ^ 0x01;
  const flipped = `${prefix}.${seg}.${sigBytes.toString('base64url')}`;
  assert.deepEqual(verifyToken(flipped, GOLDEN_OPTS), { ok: false, reason: 'signature verify failed' });

  const truncated = `${prefix}.${seg}.${sig.slice(0, 20)}`;
  assert.deepEqual(verifyToken(truncated, GOLDEN_OPTS), { ok: false, reason: 'malformed signature' });

  const otherKey = generateKey();
  assert.deepEqual(
    verifyToken(GOLDEN_TOKEN, { ...GOLDEN_OPTS, issuerId: otherKey.id }),
    { ok: false, reason: 'signature verify failed' },
  );
});

test('golden aid1 vector: JTI replay is rejected on second claim', () => {
  const cache = new JtiCache();
  const v1 = verifyToken(GOLDEN_TOKEN, GOLDEN_OPTS);
  assert.equal(v1.ok, true);
  if (!v1.ok) return;

  assert.equal(cache.claim(v1.payload.jti!, v1.payload.exp, VALID_NOW_MS), true);
  assert.equal(cache.claim(v1.payload.jti!, v1.payload.exp, VALID_NOW_MS + 1000), false);
});

test('JtiCache enforces maxEntries cap (fail-closed) and recovers once entries expire', () => {
  assert.equal(DEFAULT_JTI_MAX_ENTRIES, 100_000);
  const cache = new JtiCache({ maxEntries: 3, sweepIntervalMs: 60_000, amortizedProbes: 2 });
  const t0 = 1_700_000_000_000;
  const expShort = t0 / 1000 + 60;
  const expLong = t0 / 1000 + 600;

  assert.equal(cache.claim('j1', expShort, t0), true);
  assert.equal(cache.claim('j2', expShort, t0), true);
  assert.equal(cache.claim('j3', expLong, t0), true);
  assert.equal(cache.size, 3);

  // Cache is full of live unexpired entries -> fail closed (never evict live JTI!).
  assert.equal(cache.claim('j4', expLong, t0 + 10_000), false);
  assert.equal(cache.size, 3);
  // Existing live JTIs remain protected against replay.
  assert.equal(cache.claim('j1', expShort, t0 + 10_000), false);
  assert.equal(cache.claim('j3', expLong, t0 + 10_000), false);

  // Once j1 & j2 expire, cache sweeps them and accepts new claims while still blocking j3 replay.
  const tAfterShort = (expShort + 1) * 1000;
  assert.equal(cache.claim('j4', expLong, tAfterShort), true);
  assert.equal(cache.size, 2); // j3 + j4
  assert.equal(cache.claim('j3', expLong, tAfterShort), false);
});

test('JtiCache rejects already-expired claims and invalid constructor options', () => {
  const cache = new JtiCache({ maxEntries: 10 });
  const nowMs = 1_700_000_000_000;
  assert.equal(cache.claim('expired-now', nowMs / 1000, nowMs), false);
  assert.equal(cache.claim('expired-past', nowMs / 1000 - 1, nowMs), false);
  assert.equal(cache.claim('nan-exp', Number.NaN, nowMs), false);
  assert.equal(cache.size, 0);

  assert.throws(() => new JtiCache({ maxEntries: 0 }), RangeError);
  assert.throws(() => new JtiCache({ maxEntries: -5 }), RangeError);
  assert.throws(() => new JtiCache({ maxEntries: 1.5 }), RangeError);
  assert.throws(() => new JtiCache({ sweepIntervalMs: -1 }), RangeError);
  assert.throws(() => new JtiCache({ amortizedProbes: -1 }), RangeError);
});
