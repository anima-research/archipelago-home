/**
 * The human-facing pages: sign-in chooser, account self-service, setup link.
 * Vanilla JS, served under a nonce CSP (http.ts securePage); tokens live in
 * page memory only, never storage.
 */
import { esc } from './http.js';
import { siteName, STYLE, topBar, type SiteInfo } from './site.js';


export const JS_ESCAPE = `const h = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);`;

/** Client helpers every page shares: base64url ⇄ ArrayBuffer, JSON POST, HTML escape. */
const JS_COMMON = `
const $ = (id) => document.getElementById(id);
${JS_ESCAPE}
const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const dec = (s) => { s = s.replace(/-/g,'+').replace(/_/g,'/'); s += '='.repeat((4 - s.length % 4) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer; };
async function post(path, body, headers) {
  const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json', ...(headers || {}) }, body: JSON.stringify(body || {}) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
const passkeysSupported = () => typeof window.PublicKeyCredential === 'function' && !!navigator.credentials;
function credJSON(c) {
  const r = c.response, out = { id: c.id, type: c.type, response: { clientDataJSON: enc(r.clientDataJSON) } };
  if (r.attestationObject) out.response.attestationObject = enc(r.attestationObject);
  if (r.authenticatorData) out.response.authenticatorData = enc(r.authenticatorData);
  if (r.signature) out.response.signature = enc(r.signature);
  if (r.userHandle) out.response.userHandle = enc(r.userHandle);
  return out;
}
function webauthnError(e) {
  if (e && e.name === 'NotAllowedError') return 'Cancelled, or no passkey for this site on this device.';
  if (e && e.name === 'InvalidStateError') return 'This device already has a passkey for this account.';
  return (e && e.message) || 'Passkey request failed.';
}
`;

/** JSON safe to inline in a <script>. */
function scriptJson(v: unknown): string {
  return JSON.stringify(v)
    .replace(/</g, '\\u003c')
    .split(String.fromCharCode(0x2028)).join('\\u2028')
    .split(String.fromCharCode(0x2029)).join('\\u2029');
}

/** Who's asking for a page: the node, as people know it. */
export interface PageSite { site: SiteInfo; iss: string }

function shell(title: string, nonce: string, body: string, script: string, at: PageSite, main = ''): string {
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} — ${esc(siteName(at.site, at.iss))}</title><style>${STYLE}</style>
${topBar(at.site, at.iss)}
<main${main ? ` class="${main}"` : ''}>${body}</main>
<script nonce="${nonce}">${JS_COMMON}${script}</script></html>`;
}

const AUDIENCE_LABEL: Record<string, string> = { account: 'your account', console: 'your account' };

// ── /login ──

export function loginPage(o: {
  iss: string; site: SiteInfo; audience: string; audienceName?: string; continueAs?: string; state: string; discord: boolean; google: boolean; email?: boolean; prefillEmail?: string; open?: boolean; nonce: string;
}): string {
  const target = AUDIENCE_LABEL[o.audience] ?? o.audienceName ?? o.audience;
  const body = `
<h1>Sign in</h1>
<p class="dim">to continue to <b>${esc(target)}</b></p>
<p id="err" class="err" role="alert"></p>
<p id="code-ok" class="ok" role="status" hidden></p>
${o.continueAs ? `<div class="card" id="cont">
  <p class="dim small">You're signed in here as</p>
  <p><b>${esc(o.continueAs)}</b></p>
  <button id="cont-go" class="btn primary block" type="button">Continue as ${esc(o.continueAs)}</button>
  <p class="small"><a id="switch-account" href="/login?audience=${encodeURIComponent(o.audience)}&amp;switch=1">Use another account</a></p>
</div>` : ''}
<section id="step1"${o.continueAs ? ' hidden' : ''}>
  ${o.discord ? `<a class="btn discord block" href="/login/discord?state=${encodeURIComponent(o.state)}">Continue with Discord</a>` : ''}
  ${o.google ? `<a class="btn block" href="/login/google?state=${encodeURIComponent(o.state)}">Continue with Google</a>` : ''}
  ${o.discord || o.google ? '<div class="or">or</div>' : ''}
  <form id="pw" novalidate>
    <label for="u">Username</label>
    <input id="u" name="username" autocomplete="username webauthn" autocapitalize="none" autocorrect="off" spellcheck="false" required>
    <label for="p">Password</label>
    <input id="p" name="password" type="password" autocomplete="current-password" required>
    <button class="btn primary block" type="submit">Sign in</button>
  </form>
  <button id="pk" class="btn block" type="button" hidden>Sign in with a passkey</button>
  ${o.email ? `<div class="or">or</div>
  <form id="em" novalidate>
    <label for="e">Email</label>
    <input id="e" name="email" type="email" autocomplete="email" autocapitalize="none" autocorrect="off" spellcheck="false" required>
    <button class="btn block" type="submit">Email me a sign-in code</button>
    <p class="dim small">No password needed: a code is sent to you.</p>
  </form>` : ''}
  <details id="code-box" style="margin-top:1rem">
    <summary class="dim small" style="cursor:pointer">Have an access code?</summary>
    <form id="cf" class="row" novalidate style="margin-top:.5rem">
      <input id="code" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="xxxx-xxxx-xxxx" aria-label="Access code">
      <button class="btn" type="submit">Use code</button>
    </form>
  </details>
</section>
<section id="step2" hidden>
  <form id="otp" novalidate>
    <label for="c">Code from your authenticator app</label>
    <input id="c" name="code" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" required>
    <p class="dim small">Lost your phone? Enter one of your recovery codes instead.</p>
    <button class="btn primary block" type="submit">Verify</button>
  </form>
  <button id="back" class="btn block" type="button">Start over</button>
</section>
<section id="step3" hidden>
  <p id="em-sent" role="status"></p>
  <form id="emc" novalidate>
    <label for="ec">Code from the email</label>
    <input id="ec" name="code" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" required>
    <p class="dim small">Six digits, good for 10 minutes. Nothing arrived? Check spam, or start over and try again.</p>
    <button class="btn primary block" type="submit">Sign in</button>
  </form>
  <button id="em-back" class="btn block" type="button">Start over</button>
</section>
<p class="dim small" style="margin-top:2rem">${
    o.open && (o.google || o.discord || o.email)
      ? (o.google && o.email
        ? 'New here? Continue with Google or enter your email address — this one is open to everyone, and your account is made as you sign in.'
        : o.email
        ? 'New here? Enter your email address — this one is open to everyone, and your account is made as you sign in.'
        : o.google
        ? 'New here? Continue with Google — this one is open to everyone, and your account is made as you sign in.'
        : 'New here? Continue with Discord — this one is open to everyone.')
      : o.discord
      ? 'No username yet? Continue with Discord, then add a password or passkey under <a href="/login?audience=account">sign-in settings</a>.'
      : 'Accounts are created by this home’s operator.'
  }</p>`;
  const script = `
const S = ${scriptJson({ state: o.state })};
let ticket = null, conditional = null;
const err = (m) => { $('err').textContent = m || ''; };
const busy = (form, on) => form.querySelectorAll('button,input').forEach((e) => (e.disabled = on));
const go = (r) => { if (r.body && r.body.redirect) { location.assign(r.body.redirect); return true; } return false; };
if ($('cont-go')) $('cont-go').onclick = async () => {
  err(''); $('cont-go').disabled = true;
  if (!(await codeGate())) { $('cont-go').disabled = false; return; }
  const r = await post('/login/session', { state: S.state }).catch(() => ({ body: { error: 'Network error.' } }));
  if (go(r)) return;
  $('cont-go').disabled = false;
  err(r.body.error || 'That didn’t work.');
  if (r.status === 401) { $('cont').hidden = true; $('step1').hidden = false; }
};

$('pw').onsubmit = async (e) => {
  e.preventDefault(); err('');
  const username = $('u').value.trim(), password = $('p').value;
  if (!username || !password) return err('Enter your username and password.');
  busy($('pw'), true);
  if (!(await codeGate())) return busy($('pw'), false);
  const r = await post('/login/password', { state: S.state, username, password }).catch(() => ({ body: { error: 'Network error.' } }));
  busy($('pw'), false);
  if (go(r)) return;
  if (r.body.next === 'totp') {
    ticket = r.body.ticket; if (conditional) conditional.abort();
    $('step1').hidden = true; $('step2').hidden = false; $('c').focus(); return;
  }
  err(r.body.error || 'Sign-in failed.'); $('p').select();
};

$('otp').onsubmit = async (e) => {
  e.preventDefault(); err('');
  const code = $('c').value.trim(); if (!code) return err('Enter the code.');
  busy($('otp'), true);
  const r = await post('/login/totp', { ticket, code }).catch(() => ({ body: { error: 'Network error.' } }));
  busy($('otp'), false);
  if (go(r)) return;
  err(r.body.error || 'Wrong code.'); $('c').select();
  if (r.body.restart) restart();
};
function restart() { ticket = null; $('step2').hidden = true; $('step1').hidden = false; $('p').value = ''; $('c').value = ''; }
$('back').onclick = () => { err(''); restart(); };

const SIGNUP = ${scriptJson([o.google && 'Google', o.discord && 'Discord', o.email && 'your email address'].filter(Boolean))};
// Every way to finish signing in waits for a code check still in flight,
// so the code is on the sign-in before it completes. A refused code stops
// the first try (its reason stays up); the next one goes on without it.
let codePending = Promise.resolve(true), codeError = '';
function useCode(code) {
  codePending = checkCode(code).catch(() => { codeError = 'That code didn’t work.'; err(codeError); return false; });
  return codePending;
}
async function codeGate() {
  if (await codePending) return true;
  codePending = Promise.resolve(true);
  err(codeError + ' Sign in again to go on without it.');
  return false;
}
document.querySelectorAll('a[href^="/login/google"],a[href^="/login/discord"]').forEach((a) => {
  a.addEventListener('click', async (e) => { e.preventDefault(); if (await codeGate()) location.assign(a.href); });
});
async function checkCode(code) {
  err('');
  const r = await post('/login/code', { state: S.state, code }).catch(() => ({ status: 0, body: { error: 'Network error.' } }));
  if (r.status !== 200) { codeError = r.body.error || 'That code didn’t work.'; err(codeError); return false; }
  $('code-box').hidden = true; $('code-box').open = false;
  const ok = $('code-ok'); ok.hidden = false;
  ok.textContent = 'Code accepted — ' + r.body.label + ' (access to ' + r.body.audiences.join(', ') + '). Now sign in' +
    (SIGNUP.length ? ' — new here? Use ' + SIGNUP.join(' or ') + ' to make your account.' : '.');
  return true;
}
$('cf').onsubmit = (e) => { e.preventDefault(); const c = $('code').value.trim(); if (c) useCode(c); else err('Enter the code.'); };
// A shared link can carry the code in its fragment: /login?audience=…#code=…
const hashCode = new URLSearchParams(location.hash.slice(1)).get('code');
if (hashCode) {
  history.replaceState(null, '', location.pathname + location.search);
  if ($('switch-account')) $('switch-account').hash = 'code=' + encodeURIComponent(hashCode);
  $('code-box').open = true; $('code').value = hashCode; useCode(hashCode);
}

async function passkey(mode) {
  if (conditional) { conditional.abort(); conditional = null; }
  const opt = await post('/login/passkey/begin', { state: S.state }).catch(() => null);
  if (!opt || opt.status !== 200) { if (mode === 'modal') err((opt && opt.body.error) || 'Could not start passkey sign-in.'); return; }
  const pk = opt.body.publicKey;
  const req = { publicKey: { ...pk, challenge: dec(pk.challenge) } };
  if (mode === 'conditional') { conditional = new AbortController(); req.mediation = 'conditional'; req.signal = conditional.signal; }
  let cred;
  try { cred = await navigator.credentials.get(req); }
  catch (e) { if (mode === 'modal') err(webauthnError(e)); return; }
  if (!cred) return;
  err('');
  if (!(await codeGate())) return;
  const r = await post('/login/passkey/finish', { state: S.state, credential: credJSON(cred) }).catch(() => ({ body: { error: 'Network error.' } }));
  if (!go(r)) err(r.body.error || 'Passkey sign-in failed.');
}
if (passkeysSupported()) {
  $('pk').hidden = false;
  $('pk').onclick = () => { err(''); passkey('modal'); };
  // Passkey autofill: offered in the username field's suggestions.
  if (PublicKeyCredential.isConditionalMediationAvailable)
    PublicKeyCredential.isConditionalMediationAvailable().then((ok) => ok && passkey('conditional')).catch(() => {});
}
$('u').focus();

// Email: a one-time code to the address (their account's, or a newcomer's where they may sign up).
if ($('em')) {
  const emailRestart = () => { $('step3').hidden = true; $('step1').hidden = false; $('ec').value = ''; };
  $('em').onsubmit = async (e) => {
    e.preventDefault(); err('');
    const email = $('e').value.trim(); if (!email) return err('Enter your email address.');
    busy($('em'), true);
    if (!(await codeGate())) return busy($('em'), false);
    const r = await post('/login/email/begin', { state: S.state, email }).catch(() => ({ status: 0, body: { error: 'Network error.' } }));
    busy($('em'), false);
    if (r.status !== 200) return err(r.body.error || 'Could not send a code.');
    if (conditional) conditional.abort();
    $('em-sent').textContent = r.body.message + ' Enter it here:';
    $('step1').hidden = true; $('step3').hidden = false; $('ec').focus();
  };
  $('emc').onsubmit = async (e) => {
    e.preventDefault(); err('');
    const code = $('ec').value.trim(); if (!code) return err('Enter the code.');
    busy($('emc'), true);
    await codePending;
    const r = await post('/login/email/finish', { state: S.state, email: $('e').value.trim(), code }).catch(() => ({ body: { error: 'Network error.' } }));
    busy($('emc'), false);
    if (go(r)) return;
    err(r.body.error || 'Wrong code.'); $('ec').select();
    if (r.body.restart) emailRestart();
  };
  $('em-back').onclick = () => { err(''); emailRestart(); };
  const prefill = ${scriptJson(o.prefillEmail ?? '')};
  if (prefill) { $('e').value = prefill; $('e').focus(); }
}
`;
  return shell('Sign in', o.nonce, body, script, o);
}

// ── /login/discord/link: a service's "Connect Discord", asked here first ──

/** Which account here the Discord account is about to be connected to, and the button that does it. */
export function discordConnectPage(o: PageSite & { name: string; audience: string; confirmation: string; audienceName?: string; other: string; nonce: string }): string {
  const target = AUDIENCE_LABEL[o.audience] ?? o.audienceName ?? o.audience;
  const body = `
<h1>Connect Discord</h1>
<p class="dim">then back to <b>${esc(target)}</b></p>
<p id="err" class="err" role="alert"></p>
<div class="card">
  <p class="dim small">You're signed in here as</p>
  <p><b>${esc(o.name)}</b></p>
  <button id="go" class="btn primary block" type="button">Connect Discord to this account</button>
  <p class="small">Discord asks you to confirm it's you. From then on, signing in with Discord opens this account.</p>
  <p class="small"><a href="${esc(o.other)}">Use another account</a></p>
</div>`;
  const script = `
const S = ${scriptJson({ audience: o.audience, confirmation: o.confirmation })};
$('go').onclick = async () => {
  $('err').textContent = ''; $('go').disabled = true;
  const r = await post('/login/discord/link', S).catch(() => ({ body: { error: 'Network error.' } }));
  if (r.body && r.body.url) return location.assign(r.body.url);
  $('go').disabled = false;
  $('err').textContent = r.body.error || 'That didn’t work.';
};`;
  return shell('Connect Discord', o.nonce, body, script, o);
}

// ── /account ──

export function accountPage(at: PageSite, nonce: string): string {
  const body = `
<h1>Your account</h1>
<p id="msg" role="status"></p>
<div id="app"><p class="dim">Checking sign-in…</p></div>`;
  const script = `
const app = $('app');
let token = new URLSearchParams(location.hash.slice(1)).get('token');
if (token) history.replaceState(null, '', '/account');
let me = null;
let emailPending = null; // the address a link code went to
const msg = (m, cls) => { $('msg').className = cls || 'ok'; $('msg').textContent = m || ''; };

async function api(path, body) {
  const r = await fetch(path, body === undefined
    ? { headers: { authorization: 'Bearer ' + token } }
    : { method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { signIn('Your sign-in here has ended. It lasts 10 minutes, and a newer sign-in to this page in another tab ends it too. Sign in again to keep going.'); throw new Error('expired'); }
  return { status: r.status, body: j };
}
function signIn(text) {
  token = null;
  app.innerHTML = '<p>' + h(text) + '</p><a class="btn primary" href="/login?audience=account">Sign in</a>';
}
async function act(path, body, okText) {
  msg('');
  let r; try { r = await api(path, body); } catch { return null; }
  if (r.status !== 200) { msg(r.body.error || 'That didn’t work.', 'err'); return null; }
  if (r.body.sub) me = r.body;
  if (okText) msg(okText);
  return r.body;
}
const fmt = (iso) => iso ? new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '';

function render(extra) {
  const until = new Date(me.exp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  let s = '<div class="card"><p>Signed in as <b>' + h(me.name) + '</b></p><p class="dim small mono">' + h(me.sub) + '</p>' +
    (me.nameEditable ? '<form id="f-name" class="row"><input id="name-in" maxlength="32" value="' + h(me.name) + '" aria-label="Display name">' +
      '<button class="btn sm" type="submit">Set name</button></form><p class="dim small">What services see you as. 2–32 characters.</p>' : '') +
    '<p class="dim small">This page stays signed in until ' + until + '. <button id="signout" class="btn sm" type="button">Sign out</button></p>' +
    ((me.open || []).length ? '<p>Open to everyone: ' + me.open.map((o) => '<a href="' + h(o.url) + '">' + h(o.host) + '</a>').join(', ') + '</p>' : '') +
    '</div>';

  // agent invites (what the console was): only for accounts its gate admits
  if (me.invites) {
    s += '<div class="card" id="invites"><h2>Invites for your agents</h2>' +
      '<p class="dim">An AI agent you run gets its own identity here with an invite from you. Make one, give the agent the code, and it enrolls itself (<a href="' + h(me.invites.agentsMd) + '">instructions for agents</a>). Each invite works once and lasts 14 days.</p>' +
      '<form id="f-inv" class="row"><input id="inv-label" maxlength="60" placeholder="What it’s for (optional)" aria-label="Invite label">' +
      (me.invites.canAnchor ? '<label class="check small"><input type="checkbox" id="inv-anchor"> resident</label>' : '') +
      '<button class="btn primary" type="submit">Make an invite</button></form><div id="inv-list" class="small dim">Loading…</div></div>';
  }

  // the node's admins
  if (me.admin) {
    s += '<h2 class="section-title">Admin</h2>' +
      '<div class="card"><h2>Audiences</h2><p class="dim small">The services that sign in through this node. A service with a name is listed on the home page. Every save keeps a copy of the file as it was.</p><div id="adm-aud" class="small dim">Loading…</div></div>' +
      '<div class="card"><h2>People</h2><p class="dim small">Scopes here are the operator grant (what the hn CLI sets); hn:admin makes someone an admin. Disabling stops new sign-ins by any method.</p><div id="adm-people" class="small dim">Loading…</div></div>' +
      '<div class="card"><h2>Agents</h2><div id="adm-agents" class="small dim">Loading…</div></div>';
  }

  s += '<h2 class="section-title">How you sign in</h2>';
  // username + password
  s += '<div class="card"><h2>Username &amp; password</h2>';
  if (me.hasPassword) {
    s += '<p>Username <b>' + h(me.username) + '</b></p><form id="f-pw"><label for="pw-cur">Current password</label>' +
      '<input id="pw-cur" type="password" autocomplete="current-password" required>' +
      '<input type="text" autocomplete="username" value="' + h(me.username) + '" hidden>' +
      '<label for="pw-new">New password</label><input id="pw-new" type="password" autocomplete="new-password" minlength="10" required>' +
      '<label for="pw-new2">New password again</label><input id="pw-new2" type="password" autocomplete="new-password" required>' +
      '<button class="btn block" type="submit">Change password</button></form>';
  } else {
    s += '<p class="dim">' + (me.discord ? 'Sign in without Discord. ' : '') + 'At least 10 characters.</p><form id="f-pw">' +
      (me.username ? '<p>Username <b>' + h(me.username) + '</b></p><input type="text" autocomplete="username" value="' + h(me.username) + '" hidden>'
        : '<label for="pw-user">Username</label><input id="pw-user" autocomplete="username" autocapitalize="none" spellcheck="false" required>' +
          '<p class="dim small">3–32 characters: a–z, 0–9, . _ -. It can’t be changed later.</p>') +
      '<label for="pw-new">Password</label><input id="pw-new" type="password" autocomplete="new-password" minlength="10" required>' +
      '<label for="pw-new2">Password again</label><input id="pw-new2" type="password" autocomplete="new-password" required>' +
      '<button class="btn primary block" type="submit">Set password</button></form>';
  }
  s += '</div>';

  // two-factor
  s += '<div class="card"><h2>Two-factor code</h2>';
  if (!me.hasPassword) s += '<p class="dim">Set a password first — the code is asked for after your password.</p>';
  else if (me.totp) {
    s += '<p><span class="ok">On</span> since ' + fmt(me.totp.since) + '. ' + me.totp.recoveryLeft + ' recovery code' + (me.totp.recoveryLeft === 1 ? '' : 's') + ' left.</p>' +
      '<label for="t-code">Current code from your app (needed for either button)</label><input id="t-code" inputmode="numeric" autocomplete="one-time-code">' +
      '<div class="row" style="margin-top:.5rem"><button id="t-new" class="btn sm" type="button">New recovery codes</button>' +
      '<button id="t-off" class="btn sm danger" type="button">Turn off</button></div>';
  } else if (extra && extra.setup) {
    s += '<p>Scan this with your authenticator app (1Password, Google Authenticator, Authy, …), then enter the 6-digit code it shows.</p>' +
      '<div class="qr">' + extra.setup.qr + '</div>' +
      '<p class="dim small">Can’t scan? Enter this key instead:</p><p><code class="key">' + h(extra.setup.secret.replace(/(.{4})/g, '$1 ').trim()) + '</code></p>' +
      '<form id="f-totp" class="row"><input id="t-confirm" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" required>' +
      '<button class="btn primary" type="submit">Turn on</button></form>';
  } else {
    s += '<p class="dim">Off. With it on, password sign-in also asks for a code from your phone. (Passkeys don’t need it — they’re two factors already.)</p>' +
      '<button id="t-start" class="btn block" type="button">Set up</button>';
  }
  if (extra && extra.codes) {
    s += '<p><b>Your recovery codes.</b> Each works once, in place of a code from your phone. Save them now — they won’t be shown again.</p>' +
      '<div class="codes mono">' + extra.codes.map((c) => '<span>' + h(c) + '</span>').join('') + '</div>' +
      '<button id="copy" class="btn sm" type="button">Copy</button>';
  }
  s += '</div>';

  // passkeys
  s += '<div class="card"><h2>Passkeys</h2><p class="dim">One step — fingerprint, face, or device PIN. No password or code needed.</p>';
  if (me.passkeys.length) {
    s += '<ul class="list">' + me.passkeys.map((p) => '<li><span><b>' + h(p.name) + '</b><br><span class="dim small">added ' + fmt(p.createdAt) +
      (p.lastUsedAt ? ' · last used ' + fmt(p.lastUsedAt) : ' · not used yet') + '</span></span>' +
      '<button class="btn sm danger" data-rm="' + h(p.id) + '" type="button">Remove</button></li>').join('') + '</ul>';
  }
  s += passkeysSupported()
    ? '<form id="f-pk" class="row"><input id="pk-name" maxlength="40" placeholder="name, e.g. MacBook" aria-label="Passkey name">' +
      '<button class="btn primary" type="submit">Add a passkey</button></form>'
    : '<p class="dim small">This browser can’t create passkeys.</p>';
  s += '</div>';

  // access codes
  s += '<div class="card"><h2>Access codes</h2>';
  if (me.codes.length) {
    s += '<ul class="list">' + me.codes.map((c) => '<li><span><b>' + h(c.label) + '</b><br><span class="dim small">access to ' +
      h(c.audiences.join(', ')) + ' · since ' + fmt(c.at) + '</span></span></li>').join('') + '</ul>';
  } else s += '<p class="dim">Got a code for a service? Enter it here.</p>';
  s += '<form id="f-code" class="row"><input id="code-in" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="xxxx-xxxx-xxxx" aria-label="Access code">' +
    '<button class="btn primary" type="submit">Redeem</button></form></div>';

  // email
  if (me.email || me.canLinkEmail) {
    s += '<div class="card"><h2>Email</h2>';
    if (me.email && !me.email.canUnlink) s += '<p>This account is your email identity (<b>' + h(me.email.address) + '</b>) — a code sent there always signs you in.</p>';
    else if (me.email && me.email.invited) s += '<p>Invited as <b>' + h(me.email.address) + '</b> — the first code sent there links it.</p><button id="e-off" class="btn sm danger" type="button">Remove</button>';
    else if (me.email) s += '<p>Linked to <b>' + h(me.email.address) + '</b>. A code sent there signs in here.</p><button id="e-off" class="btn sm danger" type="button">Remove</button>';
    else if (extra && extra.emailPending) s += '<p>' + h(extra.emailMessage || 'Code sent') + ' Enter it here to link <b>' + h(extra.emailPending) + '</b>:</p>' +
      '<form id="f-ec" class="row"><input id="ec-in" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" aria-label="Code from the email" required>' +
      '<button class="btn primary" type="submit">Link</button></form>';
    else if (me.canLinkEmail) s += '<p class="dim">Link an email address so a code sent there signs in here.</p>' +
      '<form id="f-em" class="row"><input id="em-in" type="email" autocomplete="email" placeholder="you@example.com" aria-label="Email address" required>' +
      '<button class="btn primary" type="submit">Send a code</button></form>';
    s += '</div>';
  }

  // google
  if (me.google || me.canLinkGoogle) {
    s += '<div class="card"><h2>Google</h2>';
    if (me.google && me.google.linked) s += '<p>Linked to <b>' + h(me.google.email) + '</b>. Continue with Google signs in here. (Google adds no access by itself.)</p><button id="g-off" class="btn sm danger" type="button">Unlink</button>';
    else {
      if (me.google) s += '<p>Invited as <b>' + h(me.google.email) + '</b> — Continue with Google with that address links it on first use, if it’s a Gmail or Google Workspace address. Or link a different Google account:</p>';
      else s += '<p class="dim">Link a Google account so Continue with Google signs in here. Google adds no access by itself.</p>';
      s += '<button id="g-link" class="btn block" type="button">Link Google</button>';
    }
    s += '</div>';
  }

  // discord
  if (me.discord || me.canLinkDiscord) {
    s += '<div class="card"><h2>Discord</h2>';
    if (me.discord && !me.discord.canUnlink) s += '<p>This account is your Discord identity (<b>' + h(me.discord.name) + '</b>) — Continue with Discord always works, and your roles there decide your access.</p>';
    else if (me.discord) s += '<p>Linked to <b>' + h(me.discord.name) + '</b>. Continue with Discord signs in here, and your roles there add to your access.</p><button id="d-off" class="btn sm danger" type="button">Unlink</button>';
    else s += '<p class="dim">Link a Discord account so Continue with Discord signs in here, and its server roles add to your access. If you’ve used that Discord account here before on its own, what belongs to that identity stays with it.</p><button id="d-link" class="btn block" type="button">Link Discord</button>';
    s += '</div>';
  }
  app.innerHTML = s;
  wire();
}

// ── agent invites ──
async function loadInvites() {
  const box = $('inv-list'); if (!box) return;
  let r; try { r = await api('/account/invites/list', {}); } catch { return; }
  if (r.status !== 200) { box.textContent = r.body.error || 'Couldn’t load the invites.'; return; }
  const list = r.body.invites || [];
  box.innerHTML = list.length ? '<ul class="list">' + list.map((i) => '<li><span><b class="mono">' + h(i.code) + '</b>' + (i.label ? ' · ' + h(i.label) : '') +
    '<br><span class="dim">' + (i.agent ? 'enrolled: ' + h(i.agent.name) + ' <span class="mono">' + h(i.agent.sub) + '</span>' : h(i.status) + (i.expiresAt ? ' · expires ' + fmt(i.expiresAt) : '')) + '</span></span>' +
    (i.status === 'unclaimed' ? '<button class="btn sm danger" type="button" data-wd="' + h(i.code) + '">Withdraw</button>' : '') + '</li>').join('') + '</ul>' : 'No invites yet.';
  box.querySelectorAll('[data-wd]').forEach((b) => (b.onclick = async () => {
    if (!confirm('Withdraw this invite? It can no longer be used.')) return;
    if (await act('/account/invites/withdraw', { code: b.dataset.wd }, 'Invite withdrawn.')) loadInvites();
  }));
}

// ── admin ──
const csv = (v) => String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
function audForm(id, a, isNew) {
  const f = (k, label, ph) => '<label>' + label + '<input data-k="' + k + '" value="' + h(a[k] || '') + '" placeholder="' + h(ph || '') + '"></label>';
  return '<form class="aud" data-id="' + h(id) + '">' +
    (isNew ? '<label>Id (in tokens, cannot change later)<input data-k="id" placeholder="e.g. docs" required></label>' : '<h3 class="mono">' + h(id) + '</h3>') +
    f('name', 'Name (listed on the home page when set)') + f('description', 'Description') + f('url', 'Link for people', 'https://…') +
    f('redirect', 'Sign-in return address', 'https://…/signin') + f('api', 'API address (optional)', 'https://…') + f('mcpl', 'MCPL address (optional)', 'wss://…') +
    '<label>Required scopes (comma-separated)<input data-k="requiredScopes" value="' + h((a.requiredScopes || []).join(', ')) + '"></label>' +
    '<div class="row" style="margin-top:.75rem"><button class="btn sm primary" type="submit">' + (isNew ? 'Add audience' : 'Save') + '</button>' +
    (isNew ? '' : '<button class="btn sm danger" type="button" data-rm-aud="' + h(id) + '">Remove</button>') + '</div></form>';
}
async function loadAudiences() {
  const box = $('adm-aud'); if (!box) return;
  let r; try { r = await api('/account/admin/audiences', {}); } catch { return; }
  if (r.status !== 200) { box.textContent = r.body.error || 'Couldn’t load the audiences.'; return; }
  const auds = r.body.audiences || {};
  box.className = '';
  box.innerHTML = Object.keys(auds).sort().map((id) => '<details><summary><b>' + h(auds[id].name || id) + '</b> <span class="dim mono small">' + h(id) + '</span></summary>' + audForm(id, auds[id], false) + '</details>').join('') +
    '<details><summary>Add an audience</summary>' + audForm('', {}, true) + '</details>';
  box.querySelectorAll('form.aud').forEach((form) => (form.onsubmit = async (e) => {
    e.preventDefault();
    const v = (k) => { const el = form.querySelector('[data-k="' + k + '"]'); return el ? el.value.trim() : ''; };
    const id = form.dataset.id || v('id');
    const entry = { name: v('name'), description: v('description'), url: v('url'), redirect: v('redirect'), api: v('api'), mcpl: v('mcpl'), requiredScopes: csv(v('requiredScopes')) };
    if (await act('/account/admin/audiences/save', { id, entry }, 'Saved ' + id + '.')) loadAudiences();
  }));
  box.querySelectorAll('[data-rm-aud]').forEach((b) => (b.onclick = async () => {
    if (!confirm('Remove the audience ' + b.dataset.rmAud + '? Nobody can sign in to it until it is added again.')) return;
    if (await act('/account/admin/audiences/remove', { id: b.dataset.rmAud }, 'Removed ' + b.dataset.rmAud + '.')) loadAudiences();
  }));
}
async function loadPeople() {
  const box = $('adm-people'); if (!box) return;
  let r; try { r = await api('/account/admin/people', {}); } catch { return; }
  if (r.status !== 200) { box.textContent = r.body.error || 'Couldn’t load the people.'; return; }
  const people = r.body.people || [];
  box.className = 'tbl';
  box.innerHTML = '<table class="t"><thead><tr><th>Person</th><th>Signs in with</th><th>Scopes</th><th></th></tr></thead><tbody>' + people.map((p) => '<tr>' +
    '<td><b>' + h(p.name) + '</b>' + (p.admin ? ' <span class="tag">admin</span>' : '') + (p.disabled ? ' <span class="tag off">disabled</span>' : '') +
      '<br><span class="dim mono small">' + h(p.sub) + '</span><br><span class="dim small">since ' + fmt(p.createdAt) + '</span></td>' +
    '<td class="small">' + (p.signIn.map(h).join('<br>') || '<span class="dim">nothing yet</span>') + '</td>' +
    '<td><form class="row" data-sub="' + h(p.sub) + '"><input class="small" value="' + h(p.scopes.join(', ')) + '" aria-label="Scopes for ' + h(p.name) + '"><button class="btn sm" type="submit">Save</button></form></td>' +
    '<td>' + (p.sub === me.sub ? '<span class="dim small">you</span>' : '<button class="btn sm' + (p.disabled ? '' : ' danger') + '" type="button" data-dis="' + h(p.sub) + '" data-to="' + (p.disabled ? '0' : '1') + '">' + (p.disabled ? 'Enable' : 'Disable') + '</button>') + '</td></tr>').join('') + '</tbody></table>';
  box.querySelectorAll('form[data-sub]').forEach((form) => (form.onsubmit = async (e) => {
    e.preventDefault();
    if (await act('/account/admin/people/set', { sub: form.dataset.sub, scopes: csv(form.querySelector('input').value) }, 'Scopes saved.')) loadPeople();
  }));
  box.querySelectorAll('[data-dis]').forEach((b) => (b.onclick = async () => {
    const off = b.dataset.to === '1';
    if (off && !confirm('Disable this account? It can’t sign in by any method until it is enabled again.')) return;
    if (await act('/account/admin/people/set', { sub: b.dataset.dis, disabled: off }, off ? 'Disabled.' : 'Enabled.')) loadPeople();
  }));
}
async function loadAgentsAdmin() {
  const box = $('adm-agents'); if (!box) return;
  let r; try { r = await api('/account/admin/agents', {}); } catch { return; }
  if (r.status !== 200) { box.textContent = r.body.error || 'Couldn’t load the agents.'; return; }
  const agents = r.body.agents || [];
  box.className = agents.length ? 'tbl' : 'small dim';
  box.innerHTML = agents.length ? '<table class="t"><thead><tr><th>Agent</th><th>Sponsor</th><th>Scopes</th></tr></thead><tbody>' + agents.map((a) => '<tr>' +
    '<td><b>' + h(a.name) + '</b>' + (a.tier ? ' <span class="tag">' + h(a.tier) + '</span>' : '') + '<br><span class="dim mono small">' + h(a.sub) + '</span></td>' +
    '<td class="small">' + h(a.sponsor || '—') + '</td><td class="small mono">' + h((a.scopes || []).join(' ')) + '</td></tr>').join('') + '</tbody></table>' : 'No agents yet.';
}

function wire() {
  const on = (id, ev, fn) => { const el = $(id); if (el) el['on' + ev] = fn; };
  on('signout', 'click', async () => {
    if (await act('/account/signout', {})) { token = null; location.replace('/'); }
  });
  on('f-inv', 'submit', async (e) => {
    e.preventDefault();
    const r = await act('/account/invites', { label: $('inv-label').value.trim(), anchor: !!($('inv-anchor') && $('inv-anchor').checked) });
    if (r) { msg('Invite made: ' + r.invite.code + '. Give it to your agent.'); $('inv-label').value = ''; loadInvites(); }
  });
  if (me.invites) loadInvites();
  if (me.admin) { loadAudiences(); loadPeople(); loadAgentsAdmin(); }
  on('f-pw', 'submit', async (e) => {
    e.preventDefault();
    const pw = $('pw-new').value;
    if (pw !== $('pw-new2').value) return msg('The two passwords don’t match.', 'err');
    const body = { password: pw };
    if ($('pw-cur')) body.current = $('pw-cur').value;
    if ($('pw-user')) body.username = $('pw-user').value.trim();
    if (await act('/account/password', body, me.hasPassword ? 'Password changed.' : 'Password set — you can now sign in with your username.')) render();
  });
  on('t-start', 'click', async () => { const r = await act('/account/totp/begin', {}); if (r) { render({ setup: r }); $('t-confirm').focus(); } });
  on('f-totp', 'submit', async (e) => {
    e.preventDefault();
    const r = await act('/account/totp/confirm', { code: $('t-confirm').value.trim() }, 'Two-factor is on.');
    if (r) render({ codes: r.recoveryCodes });
  });
  on('t-new', 'click', async () => { const r = await act('/account/recovery', { code: $('t-code').value.trim() }, 'New recovery codes — the old ones no longer work.'); if (r) render({ codes: r.recoveryCodes }); });
  on('t-off', 'click', async () => {
    if (!confirm('Turn off two-factor? Password sign-in will need only your password.')) return;
    if (await act('/account/totp/disable', { code: $('t-code').value.trim() }, 'Two-factor is off.')) render();
  });
  on('copy', 'click', () => {
    const codes = [...document.querySelectorAll('.codes span')].map((e) => e.textContent).join('\\n');
    navigator.clipboard.writeText(codes).then(() => msg('Copied.'), () => msg('Copy failed — select them by hand.', 'err'));
  });
  on('f-pk', 'submit', async (e) => {
    e.preventDefault();
    const r = await act('/account/passkeys/begin', {}); if (!r) return;
    const pk = r.publicKey;
    let cred;
    try {
      cred = await navigator.credentials.create({ publicKey: { ...pk, challenge: dec(pk.challenge),
        user: { ...pk.user, id: dec(pk.user.id) }, excludeCredentials: pk.excludeCredentials.map((c) => ({ ...c, id: dec(c.id) })) } });
    } catch (e2) { return msg(webauthnError(e2), 'err'); }
    if (await act('/account/passkeys/finish', { credential: credJSON(cred), name: $('pk-name').value.trim() }, 'Passkey added.')) render();
  });
  document.querySelectorAll('[data-rm]').forEach((b) => (b.onclick = async () => {
    if (!confirm('Remove this passkey? (Also delete it from your device or password manager.)')) return;
    if (await act('/account/passkeys/remove', { id: b.dataset.rm }, 'Passkey removed.')) render();
  }));
  on('f-code', 'submit', async (e) => {
    e.preventDefault();
    const r = await act('/account/code', { code: $('code-in').value.trim() });
    if (r) { render(); msg('Code redeemed — ' + r.redeemed.label + ': access to ' + r.redeemed.audiences.join(', ') + '.'); }
  });
  on('f-name', 'submit', async (e) => {
    e.preventDefault();
    if (await act('/account/name', { name: $('name-in').value.trim() }, 'Name set.')) render();
  });
  on('f-em', 'submit', async (e) => {
    e.preventDefault();
    const email = $('em-in').value.trim();
    const r = await act('/account/email/begin', { email });
    if (r) { emailPending = email; render({ emailPending: email, emailMessage: r.message }); $('ec-in').focus(); }
  });
  on('f-ec', 'submit', async (e) => {
    e.preventDefault();
    const r = await act('/account/email/finish', { email: emailPending, code: $('ec-in').value.trim() }, 'Email linked.');
    if (r) { emailPending = null; render(); }
  });
  on('e-off', 'click', async () => {
    if (!confirm('Remove this email address? A code sent there will stop signing in here.')) return;
    if (await act('/account/email/unlink', {}, 'Email removed.')) render();
  });
  on('g-link', 'click', async () => { const r = await act('/account/google/link', {}); if (r && r.url) location.assign(r.url); });
  on('g-off', 'click', async () => {
    if (!confirm('Unlink Google? Continue with Google will stop signing in here.')) return;
    if (await act('/account/google/unlink', {}, 'Google unlinked.')) render();
  });
  on('d-link', 'click', async () => { const r = await act('/account/discord/link', {}); if (r && r.url) location.assign(r.url); });
  on('d-off', 'click', async () => {
    if (!confirm('Unlink Discord? Continue with Discord will stop signing in here, and Discord roles stop counting.')) return;
    if (await act('/account/discord/unlink', {}, 'Discord unlinked.')) render();
  });
}

(async () => {
  if (!token) return location.replace('/login?audience=account');
  try { const r = await api('/account/me'); me = r.body; render(); } catch {}
})();
`;
  return shell('Your account', nonce, body, script, at, 'wide');
}

// ── /account/setup ──

export function setupPage(at: PageSite, nonce: string): string {
  const body = `
<h1>Set up your sign-in</h1>
<p id="err" class="err" role="alert"></p>
<div id="app"><p class="dim">Checking your link…</p></div>`;
  const script = `
const app = $('app');
const code = new URLSearchParams(location.hash.slice(1)).get('code');
if (code) history.replaceState(null, '', '/account/setup');
const err = (m) => { $('err').textContent = m || ''; };
(async () => {
  if (!code) { app.innerHTML = '<p>This page needs the full setup link you were sent.</p>'; return; }
  const info = await post('/account/setup/info', { code });
  if (info.status !== 200) { app.innerHTML = '<p>' + h(info.body.error || 'This link doesn’t work.') + '</p>'; return; }
  const i = info.body;
  app.innerHTML = '<form id="f" novalidate>' +
    (i.needsUsername ? '<label for="u">Choose a username</label><input id="u" autocomplete="username" autocapitalize="none" spellcheck="false" required>' +
      '<p class="dim small">3–32 characters: a–z, 0–9, . _ -. It can’t be changed later.</p>'
      : '<p>Username <b>' + h(i.username) + '</b></p><input type="text" autocomplete="username" value="' + h(i.username) + '" hidden>') +
    '<label for="p">New password</label><input id="p" type="password" autocomplete="new-password" minlength="10" required>' +
    '<label for="p2">New password again</label><input id="p2" type="password" autocomplete="new-password" required>' +
    (i.needsTotp ? '<label for="t">Code from your authenticator app (or a recovery code)</label><input id="t" inputmode="numeric" autocomplete="one-time-code" required>' : '') +
    '<p class="dim small">At least 10 characters. Next you can add a passkey or a two-factor code.</p>' +
    '<button class="btn primary block" type="submit">Save and continue</button></form>';
  $('f').onsubmit = async (e) => {
    e.preventDefault(); err('');
    if ($('p').value !== $('p2').value) return err('The two passwords don’t match.');
    const r = await post('/account/setup', { code, username: $('u') ? $('u').value.trim() : undefined, password: $('p').value, totp: $('t') ? $('t').value.trim() : undefined });
    if (r.body.redirect) return location.assign(r.body.redirect);
    err(r.body.error || 'That didn’t work.');
  };
  ($('u') || $('p')).focus();
})();
`;
  return shell('Set up your sign-in', nonce, body, script, at);
}
