/**
 * Hot-reloaded JSON stores — the thrice-proven pattern (discord-mcpl
 * filters → fkm observers → portal): atomic tmp+rename writes, mtime poll,
 * parse-error-keeps-previous. Plus the append-only mint audit log.
 */
import {
  appendFileSync,
  chmodSync,
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname } from 'node:path';
import { randomBytes } from 'node:crypto';
import type { PrincipalKind } from './token.js';

// ---------------------------------------------------------------------------
// Generic watched JSON file
// ---------------------------------------------------------------------------

export class JsonStore<T> {
  private value: T;
  private lastMtime: number | null = null;
  /** The file is there but unreadable or invalid: every write is refused
   *  until it's fixed, so a bad hand edit can't be overwritten by whatever
   *  this process holds (an empty store, at start). */
  private broken = false;
  private poll: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly path: string,
    private readonly validate: (raw: unknown) => T | null,
    private readonly empty: T,
    private readonly label: string,
    /** File mode for writes (e.g. 0o600 for credential files). */
    private readonly mode?: number,
  ) {
    this.value = this.loadOnce() ?? empty;
  }

  private loadOnce(): T | null {
    const was = this.broken;
    // The mtime first: a rename between the stat and the read leaves a newer
    // file under an older mtime, which the next poll re-reads — never the
    // other way round.
    try {
      this.lastMtime = statSync(this.path).mtimeMs;
    } catch {
      /* missing, or mid-rename: the read below decides */
    }
    let text: string;
    try {
      text = readFileSync(this.path, 'utf8');
    } catch (err) {
      // Missing: nothing to protect, the first write makes it. Any other
      // read failure (permissions, a directory…) is a file we must not replace.
      this.broken = (err as NodeJS.ErrnoException).code !== 'ENOENT';
      if (this.broken && !was) console.error(`[hn] ${this.label}: ${this.path} can't be read (${(err as Error).message}) — writes refused until it's fixed`);
      return null;
    }
    let v: T | null = null;
    try {
      v = this.validate(JSON.parse(text) as unknown);
    } catch {
      v = null;
    }
    this.broken = v === null;
    if (v === null && !was) console.error(`[hn] ${this.label}: ${this.path} is unreadable or failed validation — writes refused until it's fixed`);
    if (v !== null && was) console.error(`[hn] ${this.label}: ${this.path} readable again`);
    return v;
  }

  /** Worth re-reading? A changed mtime — or, while the file is broken, every
   *  time (a repair can keep the mtime); a broken file that's since gone is
   *  just missing again. */
  private changed(): boolean {
    let m: number;
    try {
      m = statSync(this.path).mtimeMs;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') this.broken = false;
      return false; // missing or mid-rename
    }
    return this.broken || m !== this.lastMtime;
  }

  startWatching(intervalMs = 3000): void {
    this.poll = setInterval(() => {
      if (!this.changed()) return;
      const next = this.loadOnce(); // logs when it turns unreadable, and when it's readable again
      if (next === null) return; // keep the previous value
      this.value = next;
      console.error(`[hn] ${this.label}: reloaded`);
    }, intervalMs);
    this.poll.unref();
  }

  stopWatching(): void {
    if (this.poll) clearInterval(this.poll);
    this.poll = null;
  }

  /** Pick up an out-of-process write (the hn CLI) now rather than at the next
   *  poll — a stat when nothing changed. Call before a read-modify-write so a
   *  concurrent CLI edit isn't clobbered. */
  refresh(): void {
    if (!this.changed()) return;
    const next = this.loadOnce();
    if (next !== null) this.value = next;
  }

  get(): T {
    return this.value;
  }

  /**
   * Read-modify-write under a lock shared with other processes (an O_EXCL
   * lock file beside the data file), re-reading the file inside the lock —
   * for stores that both the server and the hn CLI write, so neither drops
   * the other's change. `fn` throwing aborts with nothing written; `fn`
   * returning its argument unchanged writes nothing either. A file that is
   * there but can't be read throws before `fn` runs.
   */
  update(fn: (cur: T) => T): T {
    return withFileLock(`${this.path}.lock`, () => {
      const fresh = this.loadOnce();
      if (fresh !== null) this.value = fresh;
      else if (this.broken) throw this.refusal();
      const next = fn(this.value);
      if (next !== this.value) this.set(next); // fn returning its input = nothing changed, nothing written
      return next;
    });
  }

  /** Can this store write now? (Re-reads the file if it changed, so the
   *  answer is about the file on disk, not the last poll.) */
  writable(): boolean {
    this.refresh();
    return !this.broken;
  }

  private refusal(): Error {
    return new Error(`${this.label}: ${this.path} is unreadable or invalid — refusing to overwrite it; fix the file first`);
  }

  /** Atomic write-through (tmp+rename); pollers never see a half-write. */
  set(next: T): void {
    if (!this.writable()) throw this.refusal();
    mkdirSync(dirname(this.path), { recursive: true });
    // Per-writer tmp name: the server and the CLI never share one.
    const tmp = `${this.path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    writeFileSync(tmp, JSON.stringify(next, null, 2) + '\n', this.mode !== undefined ? { mode: this.mode } : undefined);
    if (this.mode !== undefined) chmodSync(tmp, this.mode); // mode only applies on create
    renameSync(tmp, this.path);
    this.value = next; // only once it's on disk: a failed write leaves nothing in memory either
    try {
      this.lastMtime = statSync(this.path).mtimeMs; // suppress self-reload
    } catch {
      /* ignore */
    }
  }
}

const LOCK_WAIT_MS = 5_000;
const LOCK_STALE_MS = 10_000;
const sleeper = new Int32Array(new SharedArrayBuffer(4));

/** Run `fn` holding `lockPath` (created O_EXCL). Holders keep it for a
 *  read-parse-write — milliseconds — so waiters spin briefly; a lock older
 *  than LOCK_STALE_MS is a crashed holder's and is broken. */
export function withFileLock<R>(lockPath: string, fn: () => R): R {
  const deadline = Date.now() + LOCK_WAIT_MS;
  let fd: number | null = null;
  while (fd === null) {
    try {
      mkdirSync(dirname(lockPath), { recursive: true });
      fd = openSync(lockPath, 'wx', 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) {
          unlinkSync(lockPath);
          continue;
        }
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; // released between our open and stat
        throw e;
      }
      if (Date.now() > deadline) throw new Error(`${lockPath} held for over ${LOCK_WAIT_MS} ms`);
      Atomics.wait(sleeper, 0, 0, 5);
    }
  }
  try {
    return fn();
  } finally {
    closeSync(fd);
    try {
      unlinkSync(lockPath);
    } catch {
      /* already gone */
    }
  }
}

// ---------------------------------------------------------------------------
// Principals
// ---------------------------------------------------------------------------

export interface Principal {
  /** Durable id: `agent:<name>@<domain>` / `service:<name>@<domain>`. */
  sub: string;
  /** Display name — unique (case-insensitive) across principals. */
  name: string;
  kind: PrincipalKind;
  /** `ed25519:<b64url>` — null for manual-token-only guests. */
  key?: string | null;
  scopes: string[];
  claims?: Record<string, unknown>;
  /** Audiences this principal may request tokens for; absent = any. */
  audiences?: string[];
  /** Lifetime of tokens minted via /token (e.g. "14d"); default 7d. */
  tokenTtl?: string;
  /** ISO — principal expired means no further token issuance. */
  expires?: string | null;
  notes?: string;
}

export interface PrincipalsFile {
  principals: Principal[];
}

function validatePrincipals(raw: unknown): PrincipalsFile | null {
  const f = raw as PrincipalsFile;
  if (!f || !Array.isArray(f.principals)) return null;
  for (const p of f.principals) {
    if (typeof p.sub !== 'string' || !p.sub) return null;
    if (typeof p.name !== 'string' || !p.name) return null;
    if (p.kind !== 'human' && p.kind !== 'agent' && p.kind !== 'service') return null;
    if (p.key != null && (typeof p.key !== 'string' || !p.key.startsWith('ed25519:'))) return null;
    if (!Array.isArray(p.scopes) || !p.scopes.every((s) => typeof s === 'string')) return null;
  }
  return f;
}

/** A principal that `add` refuses because the file as read under the lock
 *  already has its sub, its name or its key. */
export class PrincipalConflict extends Error {
  readonly field: 'sub' | 'name' | 'key';
  constructor(field: 'sub' | 'name' | 'key', message: string) {
    super(message);
    this.field = field;
  }
}

export class PrincipalStore {
  private store: JsonStore<PrincipalsFile>;

  /** False while its file is there but can't be read: nothing may be written. */
  writable(): boolean {
    return this.store.writable();
  }

  constructor(path: string) {
    this.store = new JsonStore(path, validatePrincipals, { principals: [] }, 'principals');
  }

  startWatching(): void {
    this.store.startWatching();
  }
  stopWatching(): void {
    this.store.stopWatching();
  }

  all(): Principal[] {
    return this.store.get().principals;
  }

  bySub(sub: string): Principal | undefined {
    return this.all().find((p) => p.sub === sub);
  }

  byKey(key: string): Principal | undefined {
    return this.all().find((p) => p.key === key);
  }

  nameTaken(name: string): boolean {
    const n = name.toLowerCase();
    return this.all().some((p) => p.name.toLowerCase() === n);
  }

  isLive(p: Principal, nowMs = Date.now()): boolean {
    return !p.expires || Date.parse(p.expires) > nowMs;
  }

  add(p: Principal): void {
    const name = p.name.toLowerCase();
    this.store.update((f) => {
      if (f.principals.some((x) => x.sub === p.sub)) throw new PrincipalConflict('sub', `duplicate sub ${p.sub}`);
      if (f.principals.some((x) => x.name.toLowerCase() === name)) throw new PrincipalConflict('name', `name "${p.name}" already taken`);
      if (p.key && f.principals.some((x) => x.key === p.key)) throw new PrincipalConflict('key', `key already enrolled`);
      return { principals: [...f.principals, p] };
    });
  }

  /** Replace one principal's record (`fn` returns the new one, from the
   *  record as it is under the lock). False if absent. */
  update(sub: string, fn: (p: Principal) => Principal): boolean {
    let found = false;
    this.store.update((f) => {
      const p = f.principals.find((x) => x.sub === sub);
      if (!p) return f;
      found = true;
      const next = fn(structuredClone(p));
      if (JSON.stringify(next) === JSON.stringify(p)) return f;
      return { principals: f.principals.map((x) => (x.sub === sub ? next : x)) };
    });
    return found;
  }

  /** Revocation = stop issuance (archipelago rule 2: no CRLs; outstanding
   *  tokens live out their exp). Record kept for audit. */
  revoke(sub: string, nowIso = new Date().toISOString()): boolean {
    let found = false;
    this.store.update((f) => {
      if (!f.principals.some((x) => x.sub === sub)) return f;
      found = true;
      return { principals: f.principals.map((x) => (x.sub === sub ? { ...x, expires: nowIso } : x)) };
    });
    return found;
  }
}

// ---------------------------------------------------------------------------
// Invites — portal invite semantics (check / consume / mint / revoke)
// ---------------------------------------------------------------------------

export interface Invite {
  code: string;
  label?: string;
  createdAt?: string;
  /** Scope stamp for principals enrolled through this invite. */
  scopes: string[];
  claims?: Record<string, unknown>;
  audiences?: string[];
  /** tokenTtl stamped on enrolled principals (default guest policy: short). */
  tokenTtl?: string;
  maxUses?: number;
  uses?: number;
  expiresAt?: string;
  /** Sub of the human who minted this via the console — their vouch. */
  sponsor?: string;
  /**
   * Domain the enrolled principal is anchored to: `agent:<name>@<domain>`.
   * Absent = `guest` (invited, anchored nowhere). Setting it is the home
   * vouching maximally — "we host or directly stand behind this agent" —
   * so it takes the operator (hn CLI) or an `id:anchor` holder in the
   * sponsor console, and carries the full resident grant there.
   */
  domain?: string;
}

export interface InvitesFile {
  invites: Invite[];
}

export type InviteRejection = 'unknown' | 'expired' | 'exhausted';

function validateInvites(raw: unknown): InvitesFile | null {
  const f = raw as InvitesFile;
  if (!f || !Array.isArray(f.invites)) return null;
  const seen = new Set<string>();
  for (const inv of f.invites) {
    if (typeof inv.code !== 'string' || !inv.code || seen.has(inv.code)) return null;
    if (!Array.isArray(inv.scopes)) return null;
    seen.add(inv.code);
  }
  return f;
}

function usable(inv: Invite | undefined, nowMs: number): Invite | InviteRejection {
  if (!inv) return 'unknown';
  if (inv.expiresAt && Date.parse(inv.expiresAt) <= nowMs) return 'expired';
  if (inv.maxUses !== undefined && (inv.uses ?? 0) >= inv.maxUses) return 'exhausted';
  return inv;
}

export class InviteStore {
  private store: JsonStore<InvitesFile>;

  /** False while its file is there but can't be read: nothing may be written. */
  writable(): boolean {
    return this.store.writable();
  }

  constructor(path: string) {
    this.store = new JsonStore(path, validateInvites, { invites: [] }, 'invites');
  }

  startWatching(): void {
    this.store.startWatching();
  }
  stopWatching(): void {
    this.store.stopWatching();
  }

  all(): Invite[] {
    return this.store.get().invites;
  }

  check(code: string, nowMs = Date.now()): Invite | InviteRejection {
    return usable(this.all().find((i) => i.code === code), nowMs);
  }

  /**
   * Spend one use of `code`, checked against the file as read under the
   * invite lock. `admit` runs under that lock, after the check and before the
   * use is counted; if it throws, nothing here is written.
   */
  consume(code: string, nowMs = Date.now(), admit?: (inv: Invite) => void): Invite | InviteRejection {
    let out: Invite | InviteRejection = 'unknown';
    this.store.update((f) => {
      out = usable(f.invites.find((i) => i.code === code), nowMs);
      if (typeof out === 'string') return f;
      admit?.(out);
      return { invites: f.invites.map((i) => (i.code === code ? { ...i, uses: (i.uses ?? 0) + 1 } : i)) };
    });
    return out;
  }

  mint(inv: Omit<Invite, 'code'> & { code?: string }): Invite {
    const code = inv.code ?? `inv_${randomBytes(6).toString('base64url')}`;
    const full: Invite = { uses: 0, ...inv, code };
    this.store.update((f) => {
      if (f.invites.some((i) => i.code === code)) throw new Error(`duplicate invite code ${code}`);
      return { invites: [...f.invites, full] };
    });
    return full;
  }

  revoke(code: string): boolean {
    let found = false;
    this.store.update((f) => {
      const after = f.invites.filter((i) => i.code !== code);
      if (after.length === f.invites.length) return f;
      found = true;
      return { invites: after };
    });
    return found;
  }
}

// ---------------------------------------------------------------------------
// Config: roles → scopes, audiences
// ---------------------------------------------------------------------------

export interface RoleGrant {
  scopes: string[];
  claims?: Record<string, unknown>;
}

export interface RolesConfig {
  guildId: string;
  /** Discord role id → grant. */
  map: Record<string, RoleGrant>;
}

export function rolesStore(path: string): JsonStore<RolesConfig> {
  return new JsonStore<RolesConfig>(
    path,
    (raw) => {
      const f = raw as RolesConfig;
      if (!f || typeof f.guildId !== 'string' || typeof f.map !== 'object' || f.map === null) return null;
      return f;
    },
    { guildId: '', map: {} },
    'roles',
  );
}

export interface AudienceConfig {
  /** Where the login token is delivered (URL fragment): e.g. https://worlds…/auth */
  redirect: string;
  /** For people: the service's name, a line about it, and where it lives. An audience with a name is listed
   *  on the node's home page; without one it isn't (an API-only audience, say). */
  name?: string;
  description?: string;
  url?: string;
  /** Scopes a login must have earned (via roles) to get a token for this
   *  audience at all — refusal happens at the login page, with the friendly
   *  "you need the X role" message, instead of at the service. */
  requiredScopes?: string[];
  /** Base URL of the audience's HTTP API, published at `GET /services` so
   *  hosts can resolve audience → base at runtime instead of compiling the
   *  map in. Absent = the audience has no direct HTTP seam (MCPL-only, or
   *  human-login-only) and is omitted from the directory. This file is
   *  hot-reloaded, so adding a service here reaches hosts without a restart
   *  anywhere. */
  api?: string;
  /** The audience's MCPL endpoint (`wss://…`), published at `GET /services`
   *  under `mcpl` so a host can dial the service by audience name — a
   *  resident says `mcpl_deploy {access: "body"}` and the host finds the
   *  address here. Absent = the audience has no MCPL door, or its operator
   *  hasn't published one. wss only, for the same reason as `api`: the host
   *  puts the resident's credential on this dial. */
  mcpl?: string;
  /**
   * Open to newcomers: anyone who signs in (a Google account the node has
   * never seen, a Discord account with no role) gets a token for THIS
   * audience, holding `scopes` (default: its requiredScopes) — and nothing
   * anywhere else. While any audience is open, a Google newcomer gets an
   * account row (human:google:<sub>) on first sign-in WHEREVER it started —
   * the row holds nothing, so closed audiences still refuse it (pointing at
   * the open ones). Absent = only people with a grant get in.
   */
  signup?: { scopes?: string[] };
  /**
   * Open to everyone with an account on this node, holding `scopes` (default:
   * its requiredScopes) for THIS audience only — for a service that keeps its
   * own permissions. Unlike `signup` it makes no accounts and admits nobody
   * without one.
   */
  accounts?: { scopes?: string[] };
}

export type AudiencesConfig = Record<string, AudienceConfig>;

/** This node's own audiences: never opened to newcomers by an audiences.json
 *  entry of the same name (a `console` entry would hand strangers the
 *  sponsor console), and never minted at the agents' exchange (exchange.ts). */
export const NODE_AUDIENCES: ReadonlySet<string> = new Set(['account', 'console']);

/** An audience an agent can hold: one that audiences.json registers
 *  (`known`) and that isn't the node's own. Enrollment's first token is for
 *  the first of an invite's that is, and the console mints no invite with none. */
export function agentCanHold(audience: string, known: readonly string[]): boolean {
  return !NODE_AUDIENCES.has(audience) && known.includes(audience);
}

/** What an open audience gives anyone who signs in to it, or null if it isn't open. */
export function signupGrant(all: AudiencesConfig, name: string): RoleGrant | null {
  const a = NODE_AUDIENCES.has(name) ? undefined : all[name];
  return a?.signup ? { scopes: [...(a.signup.scopes ?? a.requiredScopes ?? [])] } : null;
}

/** What an audience gives everyone who has an account here, or null if it needs a grant. */
export function accountsGrant(all: AudiencesConfig, name: string, hasAccount: boolean): RoleGrant | null {
  const a = NODE_AUDIENCES.has(name) || !hasAccount ? undefined : all[name];
  return a?.accounts ? { scopes: [...(a.accounts.scopes ?? a.requiredScopes ?? [])] } : null;
}

/** `signup` (and `accounts`) must be a plain object, its `scopes` (if any) strings — else the
 *  file is refused and the last good one stays (an array would open the
 *  audience; a number in scopes would mint tokens verifiers reject). */
function signupOk(s: unknown, required: string[]): boolean {
  if (typeof s !== 'object' || s === null || Array.isArray(s)) return false;
  const scopes = (s as { scopes?: unknown }).scopes;
  if (scopes === undefined) return true; // gets requiredScopes
  // its own scopes must still let a newcomer in
  return scopeList(scopes) && required.every((r) => (scopes as string[]).includes(r));
}
const scopeList = (v: unknown): boolean => Array.isArray(v) && v.every((x) => typeof x === 'string' && x.length > 0);

/** Is any audience open to newcomers? (What lets a Google newcomer's first
 *  sign-in make their row — independent of whether a link can be shown.) */
export function anyOpen(all: AudiencesConfig): boolean {
  return Object.keys(all).some((name) => signupGrant(all, name) !== null);
}

/** The audiences open to newcomers, each with the site to send a person to
 *  (its redirect's origin — where the service takes people in — else its
 *  `api`'s) — what a refusal page and the account page point at. */
export function openSites(all: AudiencesConfig): Array<{ audience: string; url: string; host: string }> {
  const out: Array<{ audience: string; url: string; host: string }> = [];
  for (const [audience, a] of Object.entries(all)) {
    if (!signupGrant(all, audience)) continue;
    for (const raw of [a.redirect, a.api]) {
      let u: URL;
      try {
        u = new URL(raw ?? '');
      } catch {
        continue; // malformed: try the next
      }
      if (u.protocol !== 'https:' && u.protocol !== 'http:') continue; // mailto:, data: … — no site to send anyone to
      out.push({ audience, url: u.origin, host: u.host });
      break;
    }
  }
  return out;
}

/** The published service directory: audience → API base, for audiences that
 *  declare one. Audiences without an `api` (MCPL-only, or human-login-only)
 *  are simply not in the directory — being listed here is a statement that a
 *  direct HTTP seam exists, never a statement about who may use it. */
export function serviceDirectory(audiences: AudiencesConfig): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, cfg] of Object.entries(audiences ?? {})) {
    const api = cfg?.api;
    // https only: the host attaches a bearer credential to whatever base this
    // resolves to, so a plaintext or malformed base must never enter the map.
    if (typeof api === 'string' && /^https:\/\/[^\s]+$/.test(api)) out[name] = api.replace(/\/+$/, '');
  }
  return out;
}

/** The published MCPL directory: audience → MCPL endpoint, for audiences that
 *  declare one. The same statement as serviceDirectory's, for the other seam:
 *  listed = "an MCPL door exists at this address", never "you may enter".
 *  wss only — a host attaches the resident's credential to this dial, so a
 *  plaintext or malformed endpoint must never enter the map; a host refuses
 *  to send a credential over ws:// to another machine, and this directory is
 *  the operator's word that an endpoint is safe to dial by name. */
export function mcplDirectory(audiences: AudiencesConfig): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, cfg] of Object.entries(audiences ?? {})) {
    const mcpl = cfg?.mcpl;
    if (typeof mcpl === 'string' && /^wss:\/\/[^\s]+$/.test(mcpl)) out[name] = mcpl;
  }
  return out;
}

/** Admin edits must pass the same validation as a fresh load of the file. */
export function validateAudiences(raw: unknown): AudiencesConfig | null {
  if (!raw || typeof raw !== 'object') return null;
  for (const v of Object.values(raw as AudiencesConfig)) {
    if (!v || typeof v.redirect !== 'string') return null;
    if (v.requiredScopes != null && !scopeList(v.requiredScopes)) return null; // null = none, as it always read
    if (v.signup !== undefined && !signupOk(v.signup, v.requiredScopes ?? [])) return null;
    if (v.accounts !== undefined && !signupOk(v.accounts, v.requiredScopes ?? [])) return null;
  }
  return raw as AudiencesConfig;
}

export function audiencesStore(path: string): JsonStore<AudiencesConfig> {
  return new JsonStore<AudiencesConfig>(path, validateAudiences, {}, 'audiences');
}

/** Union of scopes + merged claims for a member's role set. Pure. */
export function grantForRoles(roles: string[], cfg: RolesConfig): RoleGrant | null {
  const scopes = new Set<string>();
  let claims: Record<string, unknown> = {};
  let any = false;
  for (const r of roles) {
    const g = cfg.map[r];
    if (!g) continue;
    any = true;
    for (const s of g.scopes) scopes.add(s);
    claims = { ...claims, ...g.claims };
  }
  if (!any) return null;
  return { scopes: [...scopes], ...(Object.keys(claims).length ? { claims } : {}) };
}

// ---------------------------------------------------------------------------
// Mint audit log — append-only JSONL, never consulted at verify time
// ---------------------------------------------------------------------------

export interface MintRecord {
  at: string;
  jti?: string;
  sub: string;
  aud: string;
  scopes: string[];
  exp: number;
  by: 'oauth' | 'google' | 'password' | 'passkey' | 'email' | 'setup' | 'exchange' | 'enroll' | 'cli' | 'account' | 'admin' | 'session';
}

export class MintLog {
  constructor(private readonly path: string) {}

  append(rec: MintRecord): void {
    try {
      mkdirSync(dirname(this.path), { recursive: true });
      appendFileSync(this.path, JSON.stringify(rec) + '\n');
    } catch (err) {
      console.error(`[hn] mint log write failed: ${(err as Error).message}`);
    }
  }
}
