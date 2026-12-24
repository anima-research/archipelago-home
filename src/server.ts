/**
 * The home node HTTP service (docs/home-node.md §3). Plain node:http, no
 * framework. TLS is the fronting proxy's job (caddy/tailscale-serve);
 * default bind is loopback. The human sign-in routes live in human.ts.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadOrCreateIssuerKey, type IssuerKey } from './keys.js';
import { verifyToken, type Aid1Payload } from './token.js';
import { handleEnroll, handleTokenRequest, type ExchangeDeps } from './exchange.js';
import {
  ANCHOR_SCOPE, delegableScopes, mintSponsoredInvite, residentScopes, sponsorInviteView,
} from './console.js';
import { consoleRequiredScopes, invitePolicyStore, type InvitePolicy } from './policy.js';
import { AccountStore } from './accounts.js';
import { HumanAuth } from './human.js';
import { CodeStore } from './codes.js';
import type { SponsorIdentity } from './console.js';
import { emailSenderFromConfig, type EmailSender } from './email.js';
import type { FetchLike } from './oauth.js';
import { consoleMovedPage, enrollPage, homePage, siteStore, type SiteInfo } from './site.js';
import { SessionStore } from './sessions.js';
import { html, json, readJson } from './http.js';
import {
  audiencesStore,
  InviteStore,
  MintLog,
  PrincipalStore,
  rolesStore,
  mcplDirectory,
  serviceDirectory,
  type AudiencesConfig,
  type RolesConfig,
} from './stores.js';
import type { JsonStore } from './stores.js';

export interface ServerConfig {
  iss: string; // e.g. id.animalabs.ai
  publicUrl: string; // e.g. https://id.animalabs.ai
  bind: string;
  port: number;
  dataDir: string;
  configDir: string;
  discordClientId?: string;
  discordClientSecret?: string;
  /** Bot token for server-side role lookup (shrinks OAuth to `identify`). */
  discordBotToken?: string;
  googleClientId?: string;
  googleClientSecret?: string;
  /** A header the fronting proxy overwrites with the client address (e.g.
   *  `x-real-ip` on Railway), trusted from any peer — only for deployments
   *  where every request arrives through that proxy. Unset: X-Real-IP is
   *  trusted from loopback only. */
  clientIpHeader?: string;
  /** `resend` | `log` (email.ts); unset = no email sign-in. */
  emailProvider?: string;
  resendApiKey?: string;
  emailFrom?: string;
}

export function configFromEnv(env = process.env): ServerConfig {
  const iss = env.HN_DOMAIN ?? 'id.animalabs.ai';
  return {
    iss,
    publicUrl: env.HN_PUBLIC_URL ?? `https://${iss}`,
    bind: env.HN_BIND ?? '127.0.0.1',
    port: Number(env.HN_PORT ?? 7360),
    dataDir: env.HN_DATA_DIR ?? 'data',
    configDir: env.HN_CONFIG_DIR ?? 'config',
    discordClientId: env.DISCORD_CLIENT_ID,
    discordClientSecret: env.DISCORD_CLIENT_SECRET,
    discordBotToken: env.HN_BOT_TOKEN,
    googleClientId: env.GOOGLE_CLIENT_ID,
    googleClientSecret: env.GOOGLE_CLIENT_SECRET,
    emailProvider: env.EMAIL_PROVIDER,
    resendApiKey: env.RESEND_API_KEY,
    emailFrom: env.EMAIL_FROM,
  };
}

/**
 * The client address for rate limiting. Behind the local reverse proxy every
 * request arrives from loopback, which would put the whole internet in one
 * bucket; the proxy overwrites X-Real-IP with the real client, so it is trusted
 * only when the connection itself comes from loopback. On a platform whose
 * edge proxy is not on loopback (Railway), `trustedHeader` names the header
 * that proxy overwrites, and it is trusted from any peer.
 */
export function clientIp(req: Pick<IncomingMessage, 'headers' | 'socket'>, trustedHeader?: string): string {
  const peer = req.socket.remoteAddress ?? 'unknown';
  const loopback = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
  const header = trustedHeader ?? 'x-real-ip';
  const real = req.headers[header];
  if ((loopback || trustedHeader) && typeof real === 'string' && real.trim() && real.length <= 64) return real.trim();
  return peer;
}

/** Minimal fixed-window per-IP rate limit for the internet-facing POSTs. */
class RateLimit {
  private hits = new Map<string, { n: number; resetAt: number }>();
  constructor(private max = 30, private windowMs = 60_000) {}
  allow(ip: string, nowMs = Date.now()): boolean {
    const h = this.hits.get(ip);
    if (!h || h.resetAt <= nowMs) {
      if (this.hits.size > 10_000) this.hits.clear(); // bound memory
      this.hits.set(ip, { n: 1, resetAt: nowMs + this.windowMs });
      return true;
    }
    h.n += 1;
    return h.n <= this.max;
  }
}

export class HomeNode {
  readonly issuer: IssuerKey;
  readonly principals: PrincipalStore;
  readonly invites: InviteStore;
  readonly roles: JsonStore<RolesConfig>;
  readonly audiences: JsonStore<AudiencesConfig>;
  /** What console invites carry — the deployment's policy (policy.ts). */
  readonly invitePolicy: JsonStore<InvitePolicy>;
  readonly mintLog: MintLog;
  readonly accounts: AccountStore;
  readonly codes: CodeStore;
  /** What the node calls itself for people (config/site.json). */
  readonly site: JsonStore<SiteInfo>;
  /** Sign-in sessions (sessions.ts). */
  readonly sessions: SessionStore;
  /** Null = email sign-in off. */
  readonly email: EmailSender | null;
  readonly human: HumanAuth;
  private limiter = new RateLimit();
  private server = createServer((req, res) => {
    this.route(req, res).catch((err: unknown) => {
      console.error(`[hn] ${req.method} request failed: ${err instanceof Error ? err.message : String(err)}`);
      if (!res.headersSent) json(res, 500, { error: 'internal error' });
      else res.end();
    });
  });

  constructor(readonly cfg: ServerConfig, opts: { fetchImpl?: FetchLike; email?: EmailSender } = {}) {
    this.issuer = loadOrCreateIssuerKey(join(cfg.dataDir, 'issuer-key.pem'));
    this.principals = new PrincipalStore(join(cfg.dataDir, 'principals.json'));
    this.invites = new InviteStore(join(cfg.dataDir, 'invites.json'));
    this.roles = rolesStore(join(cfg.configDir, 'roles.json'));
    this.audiences = audiencesStore(join(cfg.configDir, 'audiences.json'));
    this.invitePolicy = invitePolicyStore(join(cfg.configDir, 'invite-policy.json'));
    this.mintLog = new MintLog(join(cfg.dataDir, 'minted.jsonl'));
    this.accounts = new AccountStore(join(cfg.dataDir, 'accounts.json'));
    this.codes = new CodeStore(join(cfg.dataDir, 'codes.json'));
    this.site = siteStore(join(cfg.configDir, 'site.json'));
    this.sessions = new SessionStore(join(cfg.dataDir, 'sessions.json'));
    this.email = opts.email ?? emailSenderFromConfig(cfg, opts.fetchImpl);
    this.human = new HumanAuth({
      codes: this.codes,
      email: this.email,
      cfg,
      issuer: this.issuer,
      accounts: this.accounts,
      principals: this.principals,
      roles: this.roles,
      audiences: this.audiences,
      mintLog: this.mintLog,
      invitePolicy: this.invitePolicy,
      allow: (ip) => this.limiter.allow(ip),
      fetchImpl: opts.fetchImpl,
      site: this.site,
      invites: this.invites,
      sessions: this.sessions,
    });
  }

  private exchangeDeps(): ExchangeDeps {
    return {
      issuer: this.issuer,
      iss: this.cfg.iss,
      principals: this.principals,
      invites: this.invites,
      mintLog: this.mintLog,
      knownAudiences: () => Object.keys(this.audiences.get()),
      nameTaken: (n) => this.accounts.nameTaken(n),
    };
  }

  /** Resolves with the bound port (useful with port 0 in tests). */
  start(): Promise<number> {
    for (const s of [this.principals, this.invites, this.roles, this.audiences, this.site, this.invitePolicy, this.accounts, this.codes]) s.startWatching();
    return new Promise((resolve) =>
      this.server.listen(this.cfg.port, this.cfg.bind, () => {
        const addr = this.server.address();
        const port = typeof addr === 'object' && addr ? addr.port : this.cfg.port;
        console.error(`[hn] home node for ${this.cfg.iss} on ${this.cfg.bind}:${port} — issuer ${this.issuer.id}`);
        if (!this.cfg.discordClientId) console.error('[hn] DISCORD_CLIENT_ID unset — Discord login off (username/passkey login still on)');
        if (!this.cfg.googleClientId) console.error('[hn] GOOGLE_CLIENT_ID unset — Google login off');
        if (!this.email) console.error('[hn] EMAIL_PROVIDER unset — email sign-in off');
        if (!this.invitePolicy.get().configured) console.error('[hn] no config/invite-policy.json — the sponsor console is off');
        resolve(port);
      }),
    );
  }

  stop(): void {
    this.server.close();
    this.principals.stopWatching();
    this.invites.stopWatching();
    this.roles.stopWatching();
    this.audiences.stopWatching();
    this.invitePolicy.stopWatching();
    this.accounts.stopWatching();
    this.codes.stopWatching();
  }

  // ── routing ──

  private async route(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      return json(res, 400, { error: 'bad request' });
    }
    try {
      const ip = clientIp(req, this.cfg.clientIpHeader);
      if (req.method === 'GET' && url.pathname === '/.well-known/mcpl-identity') {
        return json(res, 200, { scheme: 'ed25519', domain: this.cfg.iss, publicKey: this.issuer.id });
      }
      if (req.method === 'GET' && url.pathname === '/healthz') {
        return json(res, 200, { ok: true, principals: this.principals.all().length });
      }
      if (req.method === 'GET' && url.pathname === '/services') {
        // The service directory. Hosts resolve audience → API base from here
        // at runtime, so a new archipelago service is reachable as soon as it
        // lands in audiences.json (hot-reloaded) — no host restart, no recipe
        // edit, nothing compiled in.
        //
        // Deliberately unauthenticated and NOT a permission statement: these
        // are public base URLs. Whether a given principal may actually use one
        // is still decided where it was always decided — at POST /token, which
        // refuses an audience the principal isn't allowed.
        // `mcpl` is the same directory for the other seam: audience → MCPL
        // endpoint (wss), so a host can dial a service by audience name
        // (`mcpl_deploy {access}` with no url) and never hold an address.
        const audiences = this.audiences.get();
        return json(res, 200, { home: this.cfg.iss, services: serviceDirectory(audiences), mcpl: mcplDirectory(audiences) });
      }
      if (req.method === 'GET' && url.pathname === '/agents.md') {
        // The door explains itself: everything a non-Connectome agent (or its
        // operator) needs to enroll and connect, without a human walkthrough.
        return markdown(res, agentsGuide(this.cfg.configDir));
      }
      if (await this.human.route(req, url, res, ip)) return;
      if (req.method === 'GET' && url.pathname === '/enroll') {
        // the URL an invite hands an agent is opened in a browser too: say what it's for
        return html(res, 200, enrollPage({ site: this.site.get(), iss: this.cfg.iss, publicUrl: this.cfg.publicUrl }));
      }
      if (url.pathname.startsWith('/console')) {
        if (!this.limiter.allow(ip)) return json(res, 429, { error: 'rate limited' });
        if (await this.consoleRoute(req, url, res)) return;
      }
      if (req.method === 'POST' && (url.pathname === '/token' || url.pathname === '/enroll')) {
        if (!this.limiter.allow(ip)) return json(res, 429, { error: 'rate limited' });
        const body = await readJson(req);
        const result =
          url.pathname === '/token'
            ? handleTokenRequest(body, this.exchangeDeps())
            : handleEnroll(body, this.exchangeDeps());
        return json(res, result.status, result.body);
      }
      if (req.method === 'GET' && url.pathname === '/') {
        return html(res, 200, homePage({ site: this.site.get(), iss: this.cfg.iss, issuerId: this.issuer.id, audiences: this.audiences.get() }));
      }
      json(res, 404, { error: 'not found' });
    } catch (err) {
      console.error(`[hn] ${req.method} ${url.pathname} error: ${(err as Error).message}`);
      if (!res.headersSent) json(res, 500, { error: 'internal error' });
      else res.end();
    }
  }

  // ── sponsor console (see console.ts header for the design) ──

  /** Verify a Bearer console token, a person's whose account isn't disabled
   *  and whose Discord-only identity no other row has linked since; null (the
   *  refusal written) on failure. The scopes it must carry are the invite
   *  policy's console gate. */
  private consoleAuth(req: IncomingMessage, res: ServerResponse): Aid1Payload | null {
    const gate = consoleRequiredScopes(this.invitePolicy.get());
    if (gate === null) {
      json(res, 503, { error: 'this home has no invite policy (config/invite-policy.json), so the console is off' });
      return null;
    }
    const m = /^Bearer (.+)$/.exec(req.headers.authorization ?? '');
    const v = m
      ? verifyToken(m[1]!, { issuerId: this.issuer.id, iss: this.cfg.iss, aud: 'console', requireScopes: gate })
      : ({ ok: false, reason: 'no bearer token' } as const);
    if (!v.ok || v.payload.kind !== 'human') {
      json(res, 401, { error: v.ok ? 'not a person' : v.reason });
      return null;
    }
    if (this.accounts.bySub(v.payload.sub)?.disabled) {
      json(res, 403, { error: 'account disabled' });
      return null;
    }
    if (this.accounts.linkedElsewhere(v.payload.sub)) {
      json(res, 401, { error: 'this Discord account is now linked to another account here; sign in again' });
      return null;
    }
    if (!this.human.signedInHere(req, res, 'console', v.payload.jti)) return null;
    // The gate holds live too: a scope the operator now withholds no longer opens the console.
    const missing = gate.filter((s) => !this.sponsor(v.payload).scopes.includes(s));
    if (missing.length) {
      json(res, 403, { error: `missing ${missing.join(', ')}` });
      return null;
    }
    return v.payload;
  }

  /** The sponsor as the console acts for them: what the operator withholds
   *  now (`hn user restrict --withhold`) is out of their token's scopes, so
   *  it neither passes on nor counts as authority (id:anchor) — live, not
   *  from when the console token was issued. */
  private sponsor(who: { sub: string; name: string; scopes: string[] }): SponsorIdentity {
    const withhold = this.accounts.bySub(who.sub)?.withhold;
    return {
      sub: who.sub, name: who.name,
      scopes: withhold?.length ? who.scopes.filter((s) => !withhold.includes(s)) : who.scopes,
      ...(withhold?.length ? { withhold } : {}),
    };
  }

  private async consoleRoute(req: IncomingMessage, url: URL, res: ServerResponse): Promise<boolean> {
    if (url.pathname.startsWith('/console/') && !this.accounts.writable()) {
      // The console reads each sponsor's restrictions from accounts.json: unreadable, it knows none.
      json(res, 503, { error: 'the console is unavailable right now — try again later' });
      return true;
    }
    if (url.pathname === '/console' && req.method === 'GET') {
      // the console's page is part of /account now; its API below stays for scripts
      html(res, 200, consoleMovedPage({ site: this.site.get(), iss: this.cfg.iss }));
      return true;
    }
    if (url.pathname === '/console/me' && req.method === 'GET') {
      const who = this.consoleAuth(req, res);
      if (who) {
        const s = this.sponsor(who);
        const keep = (list: string[]) => list.filter((x) => !s.withhold?.includes(x));
        json(res, 200, {
          sub: who.sub, name: who.name,
          delegable: keep(delegableScopes(this.invitePolicy.get(), s.scopes)),
          canAnchor: s.scopes.includes(ANCHOR_SCOPE), home: this.cfg.iss,
          ...(s.scopes.includes(ANCHOR_SCOPE) ? { residentScopes: keep(residentScopes(this.invitePolicy.get())) } : {}),
        });
      }
      return true;
    }
    if (url.pathname === '/console/invites' && req.method === 'GET') {
      const who = this.consoleAuth(req, res);
      if (who) json(res, 200, { invites: sponsorInviteView(this.invites, this.principals, who.sub) });
      return true;
    }
    if (url.pathname === '/console/invites' && req.method === 'POST') {
      const who = this.consoleAuth(req, res);
      if (!who) return true;
      const body = (await readJson(req)) as { label?: unknown; anchor?: unknown } | null;
      // A body can take minutes to arrive: an expiry or a disable meanwhile counts.
      if (!this.consoleAuth(req, res)) return true;
      const r = mintSponsoredInvite(this.invites, this.invitePolicy.get(), this.sponsor(who),
        typeof body?.label === 'string' ? body.label : undefined,
        { anchorDomain: body?.anchor === true ? this.cfg.iss : null,
          knownAudiences: Object.keys(this.audiences.get()) });
      if (!r.ok) {
        json(res, r.status, { error: r.error });
        return true;
      }
      this.mintLog.append({
        at: new Date().toISOString(), sub: who.sub, aud: 'console',
        scopes: r.invite.scopes, exp: Math.floor(Date.parse(r.invite.expiresAt!) / 1000), by: 'cli',
      });
      console.error(`[hn] console: ${who.sub} (${who.name}) minted invite ${r.invite.code} [${r.invite.scopes.join(' ')}]`);
      json(res, 200, { invite: r.invite });
      return true;
    }
    return false;
  }
}

// ── helpers ──

function markdown(res: ServerResponse, body: string): void {
  res.writeHead(200, { 'content-type': 'text/markdown; charset=utf-8', 'cache-control': 'public, max-age=300' });
  res.end(body);
}

/** `<config dir>/agents.md` when the deployment has its own wording (read
 *  on each request, so an edit lands at once), else the repo's
 *  docs/AGENTS.md, loaded once per process — it ships in the repo so the
 *  served guide is versioned with the endpoints it documents. */
let agentsGuideCache: string | null = null;
function agentsGuide(configDir: string): string {
  const own = join(configDir, 'agents.md');
  try {
    if (statSync(own).isFile()) return readFileSync(own, 'utf8');
  } catch {
    /* absent or unreadable: the built-in one */
  }
  if (agentsGuideCache === null) {
    const here = dirname(fileURLToPath(import.meta.url));
    // src/ layout in dev (tsx/bun), dist/src/ when built — walk up to repo root.
    for (const rel of ['../docs/AGENTS.md', '../../docs/AGENTS.md']) {
      try {
        agentsGuideCache = readFileSync(join(here, rel), 'utf8');
        break;
      } catch {
        /* try next */
      }
    }
    agentsGuideCache ??= '# agents.md\n\nGuide missing from this deployment — ask the operator.\n';
  }
  return agentsGuideCache;
}
