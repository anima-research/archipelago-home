/**
 * The sponsor console — a person holding this home's console scopes mints
 * invites for THEIR OWN agents (docs/home-node.md §3; the lightweight
 * forerunner of the vouched tier in docs/VISION.md).
 *
 * What an invite carries — which scopes a sponsor may pass on, what every
 * invite or every anchored invite gets, which audiences follow from which
 * scopes, who may open the console — is the deployment's invite policy
 * (config/invite-policy.json, see policy.ts), not code. This file is the rules
 * that hold whatever the policy says.
 *
 * Design constraints, in order:
 *  - People make invites on their account page (human.ts), which draws on the
 *    same rules and budget; the /console API stays for the holder of a
 *    token for the built-in `console` audience. That token is verified
 *    offline per request — the home node consuming its own credential
 *    format — and works only with the cookie its sign-in set, which a
 *    browser handed the token in a link doesn't have.
 *  - Delegation never exceeds the sponsor: an invite's scopes are the
 *    sponsor's scopes ∩ the policy's `delegable` ones. You cannot mint your
 *    agent into rooms you can't enter yourself. The bounded exceptions are
 *    each a list the deployment names: `baseline` scopes ride on every
 *    invite; `id:anchor` holders grant `anchorGrantable` scopes outright,
 *    and an anchored invite carries every `resident` scope — both resting on
 *    the home's own `id:anchor` authority.
 *  - Sponsorship is visible: the invite (and every principal enrolled
 *    through it) carries who vouched — their standing rides on it.
 */
import { agentCanHold, type Invite, type InviteStore, type PrincipalStore } from './stores.js';
import { audiencesFor, consoleRequiredScopes, scopesWithRole, type InvitePolicy } from './policy.js';

/** Active = still claimable. The budget counts these, not lifetime mints. */
const SPONSOR_BUDGET = 3;
const INVITE_LIFETIME_MS = 14 * 24 * 3_600_000;
const AGENT_TOKEN_TTL = '7d';

/** What this sponsor may pass on: their scopes ∩ the delegable ones, plus
 *  the anchor-grantable ones outright if they hold `id:anchor`. */
export function delegableScopes(policy: InvitePolicy, sponsorScopes: string[]): string[] {
  const scopes = scopesWithRole(policy, 'delegable').filter((s) => sponsorScopes.includes(s));
  if (sponsorScopes.includes(ANCHOR_SCOPE)) {
    for (const s of scopesWithRole(policy, 'anchorGrantable')) if (!scopes.includes(s)) scopes.push(s);
  }
  return scopes;
}

export interface SponsorIdentity {
  sub: string; // human:discord:…
  name: string;
  scopes: string[];
  /** Scopes the operator withholds from this person (`hn user restrict
   *  --withhold`): never passed on either, whatever the policy adds. */
  withhold?: string[];
}

export function activeSponsorInvites(invites: InviteStore, sponsorSub: string, nowMs = Date.now()): Invite[] {
  return invites.all().filter(
    (i) =>
      i.sponsor === sponsorSub &&
      (i.maxUses === undefined || (i.uses ?? 0) < i.maxUses) &&
      (!i.expiresAt || Date.parse(i.expiresAt) > nowMs),
  );
}

/** Authority to anchor identities at the home domain (`agent:<n>@<home>`
 *  instead of `@guest`) — the home vouching maximally, so it is its own
 *  scope, granted via the role map like everything else. */
export const ANCHOR_SCOPE = 'id:anchor';

/** What an anchored invite grants (shown on the console's anchor option). */
export function residentScopes(policy: InvitePolicy): string[] {
  return scopesWithRole(policy, 'resident');
}

export type ConsoleMintResult =
  | { ok: true; invite: Invite }
  | { ok: false; status: 403 | 429; error: string };

export interface MintOptions {
  anchorDomain?: string | null;
  /** What audiences.json registers: an invite carries only these. */
  knownAudiences: string[];
}

export function mintSponsoredInvite(
  invites: InviteStore,
  policy: InvitePolicy,
  sponsor: SponsorIdentity,
  label: string | undefined,
  opts: MintOptions,
  nowMs = Date.now(),
): ConsoleMintResult {
  // What the operator withholds is out of the sponsor's authority too (the
  // gate, delegation, id:anchor), not only out of the invite.
  if (sponsor.withhold?.length) sponsor = { ...sponsor, scopes: sponsor.scopes.filter((s) => !sponsor.withhold!.includes(s)) };
  const gate = consoleRequiredScopes(policy);
  if (gate === null) {
    return { ok: false, status: 403, error: 'this home has no invite policy (config/invite-policy.json), so the console mints nothing' };
  }
  const missing = gate.filter((s) => !sponsor.scopes.includes(s));
  if (missing.length) return { ok: false, status: 403, error: `minting requires ${missing.join(', ')}` };
  const delegable = delegableScopes(policy, sponsor.scopes);
  if (opts.anchorDomain && !sponsor.scopes.includes(ANCHOR_SCOPE)) {
    return { ok: false, status: 403, error: 'anchoring at the home domain requires the id:anchor grant' };
  }
  const active = activeSponsorInvites(invites, sponsor.sub, nowMs);
  if (active.length >= SPONSOR_BUDGET) {
    return {
      ok: false,
      status: 429,
      error: `you already have ${active.length} unclaimed invites — revoke one or wait for a claim/expiry`,
    };
  }
  const anchored = Boolean(opts.anchorDomain);
  // Anchored: the resident grant, plus anything else the sponsor could pass
  // down anyway — never less than a plain invite. Plain: what the sponsor
  // can delegate. Either way, plus the baseline every invite carries.
  const union = (...lists: string[][]) => [...new Set(lists.flat())];
  const baseline = scopesWithRole(policy, 'baseline');
  const withhold = sponsor.withhold ?? [];
  const scopes = (anchored ? union(scopesWithRole(policy, 'resident'), delegable, baseline) : union(delegable, baseline))
    .filter((s) => !withhold.includes(s));
  const audiences = audiencesFor(policy, scopes, anchored, opts.knownAudiences);
  // An empty list would be saved as "no audience allowed": enrollment would
  // consume the invite and every token request after it would fail.
  if (!audiences.length) {
    return { ok: false, status: 403, error: 'the invite policy gives this invite no audience — the operator needs an always rule, or one these scopes match' };
  }
  // Enrollment refuses an invite with no audience an agent can hold, so the
  // console doesn't mint one.
  if (!audiences.some((a) => agentCanHold(a, opts.knownAudiences))) {
    return { ok: false, status: 403, error: 'the invite policy gives this invite no audience that this node registers for agents — the operator needs to register one in audiences.json, or change the policy' };
  }
  const invite = invites.mint({
    scopes,
    label: label?.slice(0, 60) || `agent of ${sponsor.name}`,
    createdAt: new Date(nowMs).toISOString(),
    maxUses: 1,
    expiresAt: new Date(nowMs + INVITE_LIFETIME_MS).toISOString(),
    audiences,
    tokenTtl: AGENT_TOKEN_TTL,
    sponsor: sponsor.sub,
    ...(anchored ? { domain: opts.anchorDomain! } : {}),
    // Rides into the enrolled principal and thence into every token it is
    // ever issued: audiences can see (and render) who vouched.
    claims: { tier: anchored ? 'resident' : 'sponsored', sponsor: sponsor.sub, sponsorName: sponsor.name },
  });
  return { ok: true, invite };
}

/** Sponsor's view of their invites + what got enrolled through them. */
export function sponsorInviteView(
  invites: InviteStore,
  principals: PrincipalStore,
  sponsorSub: string,
  nowMs = Date.now(),
): Array<Record<string, unknown>> {
  return invites
    .all()
    .filter((i) => i.sponsor === sponsorSub)
    .map((i) => {
      const claimed = (i.uses ?? 0) >= (i.maxUses ?? 1);
      const enrolled = claimed
        ? principals.all().find((p) => p.notes?.includes(`invite ${i.code}`))
        : undefined;
      return {
        code: i.code,
        label: i.label,
        scopes: i.scopes,
        expiresAt: i.expiresAt,
        status: claimed ? 'claimed' : i.expiresAt && Date.parse(i.expiresAt) <= nowMs ? 'expired' : 'unclaimed',
        ...(enrolled ? { agent: { sub: enrolled.sub, name: enrolled.name } } : {}),
      };
    });
}
