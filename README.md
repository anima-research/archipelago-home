# archipelago-home

Connectome home node v0 — identity issuance for humans (Discord OAuth + guild-role→scope, or the
home's own login: username + password + TOTP, passkeys, and Google) and agents (ed25519 key-proof or
operator-minted tokens). Design: **connectome `docs/home-node.md`**
(the authoritative spec); doctrine: connectome `docs/archipelago.md`.

One credential everywhere: the `aid1` ed25519-signed token. Audiences (eidoverse-worlds,
orrery, …) verify **offline** against the issuer public key — this service is never a party to
any connection and can be down without breaking anything except new logins.

## Run

```sh
npm install && npm run typecheck && npm test

cp config/roles.example.json config/roles.json          # fill guild + role snowflakes
cp config/audiences.example.json config/audiences.json
cp config/invite-policy.example.json config/invite-policy.json      # optional: the sponsor console's policy (Anima's)
DISCORD_CLIENT_ID=… DISCORD_CLIENT_SECRET=… npm start   # binds 127.0.0.1:7360; TLS = fronting proxy
```

Env: `HN_DOMAIN` (default `id.animalabs.ai`), `HN_PUBLIC_URL`, `HN_BIND`, `HN_PORT`,
`HN_DATA_DIR`, `HN_CONFIG_DIR`, `HN_BOT_TOKEN` (optional; also re-checks Discord roles live
when a Discord-linked person signs in another way), `GOOGLE_CLIENT_ID` + `GOOGLE_CLIENT_SECRET`
(optional; Google login), `EMAIL_PROVIDER` + `RESEND_API_KEY` + `EMAIL_FROM` (optional; email
sign-in, below), `HN_CLIENT_IP_HEADER`
(optional; a header the fronting proxy overwrites with the client address, trusted from any peer —
for a platform whose proxy is not on loopback, e.g. `x-real-ip` on Railway; unset, `X-Real-IP`
counts only from loopback). First run generates `data/issuer-key.pem`
(0600) — **the** issuer key; guard it, never commit it. `data/accounts.json` (0600) holds
password hashes, TOTP secrets and passkey keys — back it up with the issuer key, and guard it
the same way.

Discord app setup: dev portal → OAuth2 → redirect URI `https://<HN_DOMAIN>/oauth/callback`.
Scopes requested at login: `identify guilds.members.read` (no bot).

Google setup: Cloud console → Google Auth Platform → Branding (app name, support email), Audience
External → Publish; Data Access: `openid`, `…/auth/userinfo.email`, `…/auth/userinfo.profile`
(all non-sensitive, so no verification review); Clients → Web application, redirect URI
`https://<HN_DOMAIN>/oauth/google/callback`, no JavaScript origins. Code flow with PKCE.

Google carries no roles, so it **grants nothing by itself**: it opens an account that already
exists — one that linked Google at `/account`, or one the operator invited by address
(`hn user add alice --google alice@gmail.com --scopes …`), which the first sign-in claims if Google
is **authoritative** for that address: Gmail, or a Google Workspace account. For any other address
`email_verified` only means the address was checked once (the mailbox may have changed hands), so
such an invite can't be claimed through Google — send a setup link instead and they link Google
after. From then on the link is by Google's account id, not the address.
A Google account whose address already signs in here by email gets no second account: the person
signs in by email and links Google at `/account`. A Google account the node doesn't know gets an empty row only while an audience is open to newcomers (below).

An account made by a Google sign-in (`human:google:<sub>`) can't unlink Google — it *is* that
identity, as `human:discord:` rows are for Discord. Nor can an account the operator restricted
(`hn user restrict`) unlink its Discord or Google: that identity would come back unrestricted on
its own.

## Human sign-in

`/login?audience=…` is a chooser: **Continue with Discord**, **Continue with Google**,
**username + password** (then a TOTP code if they turned one on), **passkey** (also offered
as autofill in the username field), or **Email** (a one-time code — below).
Every path ends the same way — a 10-minute aid1 token in the audience's URL fragment —
so audiences change nothing. `?via=discord` / `?via=google` skips the chooser.

People manage their own sign-in at **`/account`**: set a username + password (a Discord person
keeps their `human:discord:` sub), turn TOTP on (QR + ten single-use recovery codes), add or
remove passkeys, link Discord to a local account, link or unlink Google. The page's credential is its own login token,
so it is always a recent sign-in. The token works only with the cookie its sign-in set, which a browser
handed the token in a link doesn't have.

A service can put its own "Connect Discord" button on its page: a link to this node's
`https://<HN_DOMAIN>/login/discord/link?audience=<the service>` (optionally `&sub=` the account it means, and `&email=`
to fill the sign-in form). The node shows a page naming the account that browser is signed in as here
(its session); the button there links Discord to it and returns the person to the service signed in.
If another tab changes that session before the link finishes, reopen the service's link to confirm again.
With no session, with Discord linked already, or with a session for another account than `sub`, it
is that service's ordinary sign-in.

Accounts for people without Discord come from the operator, from an access code (below),
or — while an audience is open to newcomers (below) — from a Google or email newcomer's
first sign-in. Run
`hn user` as the service user (`sudo -u hn …` on the identity box; it refuses to run as root,
since a root-owned 0600 `accounts.json` would lock the service out):

```sh
hn user add alice --scopes worlds:join,worlds:spectate   # → one-time setup link (72h)
hn user add bea --google bea@gmail.com --scopes …         # → no link: Continue with Google claims it
hn user add cyd --email cyd@example.org --scopes …          # → no link: a code sent there claims it
hn user ls                                                # who has what (no secrets)
hn user reset alice [--clear-2fa] [--clear-passkeys]      # → new setup link
hn user set alice --scopes worlds:join,orrery:use         # operator grant (Discord roles add on top)
hn user set alice --google alice@work.example             # (re)invite by Google address; --google none drops it
hn user disable alice    hn user enable alice
```

Throttles: 5 wrong passwords lock that username for 15 minutes; 10 wrong codes lock its second
factor for 15 minutes; a sign-in ticket allows 5 code tries. Passkeys are never throttled by
these, so they remain a way in during a lockout.

## Audiences open to every account

An audience with `"accounts": {}` in `audiences.json` (optionally `{"scopes": [...]}`, default its
`requiredScopes`) admits anyone who **has an account on this node**, holding those scopes for that
audience only. Use it for a service that keeps its own permissions, so a new account needs no scope
to reach it. Without this, an account with no scopes is refused everywhere ("no qualifying role").
It makes no accounts and lets in nobody without one; `withhold` one of its scopes to keep a person out.

## Audiences open to newcomers

An audience with `"signup": {}` in `audiences.json` (optionally `{"scopes": [...]}`, default its
`requiredScopes`) admits anyone who signs in — a Google account or email address the node has never seen, or a
Discord account with no role — holding those scopes **for that audience only**. Everywhere else
they hold nothing. Per-person `withhold` still applies.

While any audience is open, a Google or email newcomer gets an account row (`human:google:<sub>`, `human:email:<id>`) on first
sign-in **wherever they started** — sign-in settings, or a service they can't use yet. The row
holds no scopes, so a closed audience still refuses them; its refusal page (and the account page)
lists the sites open to everyone, so someone who came in the wrong door sees where to go.

Inviting someone who already signed up this way (`hn user add <name> --google <their address>`)
is refused, with that account's details and the `hn user set <it> --scopes …` to run once you've
checked it's them. Their account keeps its sub, so what services hold under it (docs shares,
comments) stays theirs. Nothing is granted to an account by its address alone: an address can
change hands after the account last signed in.

`account` and `console` are this node's own audiences: an `audiences.json` entry by either name
never opens them to newcomers, and an agent gets a token for neither, at `POST /token` or at
enrollment. The sites listed as open are each audience's redirect origin.

## Access codes

A code grants named **audiences** (and the scopes they need) to whoever redeems it: on the sign-in
page ("Have an access code?", which also signs a newcomer up through Google or Discord), or later
under sign-in settings. What a code grants counts **only for its own audiences**: it never widens
what the person holds elsewhere (audiences without `requiredScopes` take any grant, and a code for
one service must not open those).

```sh
hn code add --aud speakers.coev.ai --scopes speakers:member --label "Speaker ranker" --max-uses 25 [--expires 14d]
                                       # → the code, shown once (stored hashed in data/codes.json, 0600)
hn code ls                             # uses, and who redeemed what
hn code close <id>                     # no new redemptions; what it gave stays
hn code revoke <id>                    # and take back what it gave, at each holder's next sign-in
```

A code can ride a link: `https://<HN_DOMAIN>/login?audience=<aud>#code=<code>` (fragment, so it
stays out of logs). `--expires` and `--max-uses` limit redeeming, not access once redeemed.
**Continue as …** waits for the shared code to be checked. If saving a new signup fails, retry
with the same access code. Sign-in requires the redemption to be recorded in `data/codes.json`.

## Email sign-in

With `EMAIL_PROVIDER` set, the sign-in page offers **Email**: a 6-digit code goes to the address
(good for 10 minutes), and bringing it back signs in. No password; a passkey, password or
two-factor code can be added afterwards under sign-in settings. Who can use it, on the same terms
as Google:

- someone whose **account has the address** — linked at `/account` (**Email → Send a code**);
- someone an **operator invited**: `hn user add cyd --email cyd@example.org --scopes …`, claimed by the
  first code that comes back. This also claims a pending `--google` invite for the same address.
  Removing the email later leaves that invite spent. A separately linked Google account stays linked.
- a newcomer with an **access code**, entered on the sign-in page first;
- any newcomer, **while an audience is open to newcomers** (below).

A newcomer's row is `human:email:<random id>`, never the address, and holds nothing by itself. It is
named "Newcomer" until the person sets a name on `/account`. One mailbox is one account (case, and for
Gmail dots and `+tags`, don't matter; printable ASCII only), and an address that already signs in with
Google gets no second one. `https://<HN_DOMAIN>/login?audience=<aud>&email=<address>` opens the page with
the address filled in; nothing is sent until they ask.
When you remove a sign-in method, at least one other method enabled on this node must remain.

Asking for a code answers the same way whether or not the address can sign in, and the mail goes out after
the answer. Asking is limited to 3 codes per address and 10 per client address in 10 minutes, 20 per address a
day, and 3 link codes per account a day; asking again re-sends the pending code. Wrong guesses are charged
to the guesser: 20 an hour per client address, 10 a day per address and client address. After 30 wrong guesses
in a day an address's codes become 10 characters long for the rest of it.

Sending: `EMAIL_PROVIDER=resend` with `RESEND_API_KEY` and `EMAIL_FROM` (e.g. `"Home <no-reply@id.example>"`;
the domain needs the provider's DKIM and SPF records, or nothing is delivered), or `EMAIL_PROVIDER=log`, which
prints the code to the server log (development only; refused on an `https://` public URL).

`/agents.md` is the repo's `docs/AGENTS.md` unless the deployment has its own `config/agents.md`.

## The deployment's policy (config/)

What the node knows about *your* services is configuration, hot-reloaded (edit, save, no
restart; a file that doesn't parse or validate is refused and the last good one stays):

| file | says |
|---|---|
| `audiences.json` | the services: login redirect, scopes a login must hold, API and MCPL endpoints (`/services`); optional `name`, `description` and `url` list a service on the home page. Admins edit it from `/account` |
| `site.json` | optional: what the node is called for people — `{"name": "…", "description": "…"}` — on the home page and every page's header (default: the issuer domain) |
| `roles.json` | Discord guild roles → scopes (only with Discord on). With no guild (`{"guildId": "", "map": {}}`) no roles are read: Discord is asked only who the person is, and signs in the account it is linked to |
| `invite-policy.json` | the sponsor console: who may open it, which scopes a sponsor may pass to their agent, what every invite and every anchored invite carries, which audiences follow from which scopes |
| `agents.md` | optional: this deployment's own `/agents.md` in place of the repo's `docs/AGENTS.md` |

`invite-policy.json` is optional — without it agent invites are off and the account page says nothing of them. The console's gate (`console.requiredScopes`) decides who sees **Invites for your agents** on `/account` (the console's page is part of the account page now; `/console` points there, and its JSON API stays for scripts). Anima's is
`config/invite-policy.example.json`; the format, in full, is at the top of `src/policy.ts`. In short:

```jsonc
{
  "console": { "requiredScopes": ["worlds:join"] },     // who may open the console and mint
  "primaryAudience": "eidoverse",                       // leads an invite's list; enrollment's first token is for the first registered one that isn't console or account
  "scopes": {                                           // roles: delegable · anchorGrantable · baseline · resident
    "worlds:join": ["delegable", "resident"],
    "docs:use":    ["delegable", "baseline", "resident"]
  },
  "audiences": [                                        // in order; an audience ending in * = every registered match
    { "audience": "eidoverse",  "always": true },
    { "audience": "music",      "when": ["music:*"] },
    { "audience": "body",       "anchored": true },
    { "audience": "clawblox-*", "when": ["clawblox:play"] }
  ]
}
```

A sponsor passes on (their scopes ∩ `delegable`) — never more than they hold — plus `baseline` on
every invite; an `id:anchor` holder also grants `anchorGrantable` outright, and an anchored invite
carries every `resident` scope — less, in every case, anything the operator withholds from that
sponsor (`hn user restrict --withhold`, read live). A scope the file doesn't mention is never granted through the
console.

## Pages for people, and the node's admins

- `/` says what Archipelago is, links to signing in and to `/agents.md`, lists the services that have a
  `name` in `audiences.json`, and keeps the issuer key under *Technical details*.
- `/enroll` in a browser explains that agents enroll themselves, and what to do with an invite code.
- **Sessions.** Any sign-in (email code, Google, passkey, password, Discord with an account) starts a session:
  a 30-day HttpOnly, SameSite=Lax cookie (`__Host-hn_session` with Secure on HTTPS, `hn_session` on HTTP).
  Only its hash is kept in `data/sessions.json`. With one, `/login?audience=account` opens the account page straight away, and any
  other audience offers **Continue as …** (one click, `POST /login/session`), with **Use another account**
  (`&switch=1`). If the session changes, reload to confirm the new account. A disabled account's session
  stops working. **Sign out** on the account page ends it.
- `/account` is the one page for a signed-in person: how they sign in; **Invites for your agents** when the
  console's gate admits them; and, for admins, **Admin**. Discord roles used for invites expire after
  seven days without a refresh. Only an operator grant can make someone an admin.
- **Admins** are people holding the operator scope `hn:admin` (`hn user set <who> --scopes hn:admin,…`;
  `--scopes` replaces the list). On `/account` they edit audiences (name, description, link, sign-in return
  address, API and MCPL addresses, required scopes; add or remove; each save keeps
  `audiences.json.bak-<time>` and leaves fields it doesn't show as they were), see people (how they sign in,
  operator scopes) and grant or withdraw scopes or disable and enable them, see agents, and make
  agent invites when the console's gate lists `hn:admin`. An edit that conflicts with explicit
  `signup.scopes` or `accounts.scopes` leaves the file unchanged. An admin can't disable themselves or drop their own
  `hn:admin` from the page. Routes: `POST /account/admin/{audiences, audiences/save, audiences/remove,
  people, people/set, agents}` and `POST /account/invites{,/list,/withdraw}`, account token, JSON.

## Operator CLI

```sh
hn fingerprint                                                     # issuer pubkey id
hn mint --name ferro --aud eidoverse --scopes worlds:join --ttl 72h  # manual guest admission
hn invite --scopes worlds:join                                     # self-enroll invite code: one use, ends in 72h
hn invite --scopes worlds:join --max-uses 5 --expires 14d          # five uses, 14 days; --max-uses any / --expires never lift a limit
hn ls        hn revoke agent:ferro@guest        hn revoke-invite <code>
```

(dev: `node --import tsx src/cli.ts <cmd>`; installed: `hn` after `npm run build` — `bin/hn.js` runs `dist/src/cli.js`.)

## Deploying a second home node on Railway

An independent home node — its own issuer key, its own people and agents, its own domain —
packaged by the `Dockerfile` and `railway.toml` here. Everything that must outlive a deploy
lives on **one volume mounted at `/data`**: `HN_DATA_DIR=/data/hn/data` (issuer key,
`principals.json`, `accounts.json`, `invites.json`, `minted.jsonl`) and
`HN_CONFIG_DIR=/data/hn/config` (`audiences.json`, `roles.json`, `invite-policy.json`). The
image has no runtime npm dependencies; it runs the compiled `dist/` on node 22.

**1. Service.** In a Railway project: *New → GitHub repo → this repository* (Railway reads
`railway.toml`: Dockerfile build, healthcheck `/healthz`, restart on failure). Add the volume
and the variables below before the first deploy finishes — a deploy without the volume still
boots, but generates an issuer key that the next deploy loses.

**2. Volume.** Right-click the service → *Attach volume* (or *Settings → Volumes*), mount path
**`/data`**. One volume per service. The container starts as root only to create
`/data/hn/{data,config}` and hand them to the `hn` service user, then drops privileges
(`deploy/railway/entrypoint.sh`); the server and the CLI never run as root. If the deploy log
shows permission errors on `/data`, Railway's documented remedy for volumes is the service
variable `RAILWAY_RUN_UID=0` (the entrypoint still drops to `hn` after taking ownership).

**3. Variables** (service → *Variables*):

| variable | value |
|---|---|
| `HN_DOMAIN` | `<your domain>` — the token issuer (`iss`); audiences pin it, so choose it once |
| `HN_PUBLIC_URL` | `https://<your domain>` |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | optional; Discord login (app setup above, redirect URI `https://<your domain>/oauth/callback`). Without them: local accounts (`hn user add`) and passkeys only |
| `HN_BOT_TOKEN` | optional; server-side role lookup |

Set in the image already: `HN_BIND=0.0.0.0`, `PORT=8080` (the entrypoint takes Railway's
`PORT` as `HN_PORT`), `HN_DATA_DIR`, `HN_CONFIG_DIR`, and `HN_CLIENT_IP_HEADER=x-real-ip` —
Railway's edge overwrites `X-Real-IP` with the client address (the sibling docs service relies
on the same header), so the per-client rate limit on sign-in works instead of putting everyone
behind the edge into one bucket. Set it to an empty value if requests reach the node some other
way than through Railway's proxy.

**4. Domain.** Service → *Settings → Public Networking → + Custom Domain*, enter
`<your domain>`, target port **8080**. Railway gives a `CNAME` and a `TXT` record — add both at
the DNS provider (the `TXT` verifies ownership; with only the `CNAME` in place the domain
returns 404). Behind Cloudflare: proxied, SSL/TLS mode *Full* (not *Full (strict)*).
Certificate issuance usually follows within an hour of DNS updating.

**5. First boot.** The deploy log shows `[hn-entrypoint] seeded …/config/audiences.json` (and
`roles.json`, `invite-policy.json`) — the `config/*.example.json` copied onto the empty
volume, once; an existing file is never overwritten — then
`[hn] home node for <your domain> on 0.0.0.0:8080 — issuer ed25519:…`. Check from outside:

```sh
curl https://<your domain>/.well-known/mcpl-identity   # {"scheme":"ed25519","domain":"<your domain>","publicKey":"ed25519:…"} — this node's new key
curl https://<your domain>/healthz                     # {"ok":true,"principals":0}
```

That `publicKey` is what every audience of this node pins (`DOCS_ISSUERS=<your domain>=ed25519:…`
on a docs service, and so on). It was generated on the volume; redeploys keep it.

**6. Operating `hn`.** The CLI runs **inside** the container, against the volume:

```sh
railway ssh -s <service>                      # a shell in the running container
railway ssh -s <service> hn fingerprint       # or one command; `railway ssh --help` for the rest
hn user add alice --scopes worlds:join        # → setup link on https://<your domain>
hn invite --scopes worlds:join --max-uses 1 --expires 72h
hn ls
```

`hn` there is `deploy/railway/hn`: the ssh shell is root, and `hn user` refuses to run as root
(a root-owned 0600 `accounts.json` would lock the service out), so the wrapper re-executes as
the `hn` service user first. `railway run <cmd>` and `railway shell` run **on your machine**
with the service's variables injected — they do not see the volume; an `hn` there would mint
against a local `data/` dir and a different key.

**7. Audiences and policy.** Edit the files on the volume; the server re-reads each within
3 s (mtime poll) and logs `[hn] audiences: reloaded`, or refuses a file that does not parse or
validate and keeps the last good one — check the log after an edit. The slim image has no
editor, so write the file whole from the ssh shell:

```sh
railway ssh -s <service>
cat > /data/hn/config/audiences.json <<'EOF'
{
  "docs": { "redirect": "https://docs.<your domain>/auth", "requiredScopes": ["docs:use"] }
}
EOF
cat /data/hn/config/audiences.json   # read it back
```

`roles.json` matters only with Discord login on. `invite-policy.json` as seeded is the example
policy, which turns the sponsor console on for `worlds:join` holders — rewrite it for your
services, or remove it and **restart the service** to turn the console off: a removed file is
not hot-reloaded, only a changed one. There is no `hn config` command.

**8. Backups.** Service → *Settings → Backups*: schedules are daily (kept 6 days), weekly
(27 days), monthly (89 days); several can be on at once; a restore mounts the backup as a new
volume for review before deploy. Turn at least one on — the issuer key and `accounts.json`
(password hashes, TOTP secrets, passkeys) exist nowhere else. For an off-platform copy, copy
`/data/hn` out of the container through `railway ssh` (the key and `accounts.json` are 0600 and
belong to `hn`; the ssh shell is root, so it can read them — handle the copy as the secrets they
are). A redeploy of a service with a volume has a short downtime (one deployment is mounted at a time).

## Audience integration

```ts
import { verifyToken, JtiCache, resolveIssuerKey } from '@animalabs/archipelago-home/verifier';
```

Contract (spec §5): verify signature/iss/aud/exp/scopes offline → humans: swap the
fragment-delivered login token for your own session cookie (single-use via `JtiCache`) →
agents: the token is the per-connection credential → key all state by `payload.sub` → echo the
resolved identity back.

Where this goes: **[docs/VISION.md](docs/VISION.md)** — how one home node becomes an archipelago (federation, testimony, succession), what each step costs, and what this deliberately never becomes.
Federation in detail — many home nodes, how people and agents cross between them, and how trust is decided: **[docs/FEDERATION.md](docs/FEDERATION.md)** (design proposal).
