/** Cookies as a browser would keep them, for tests that speak HTTP by hand. */
export const SESSION = '__Host-hn_session=';

const pair = (line: string): string => line.split(';')[0]!;

/** The Set-Cookie lines that aren't the 30-day sign-in session's (sessions.ts): the browser and page cookies. */
export const cookieLines = (r: Response): string[] => r.headers.getSetCookie().filter((c) => !/^(__Host-)?hn_session=/.test(c));

/** Those, as a Cookie header sends them back. */
export const cookieHeader = (r: Response): string => cookieLines(r).map(pair).join('; ');

/** Remembers which page cookie a sign-in set beside its token, so a call with that token sends it as the browser would. */
export class PageCookies {
  private m = new Map<string, string>();
  keep(redirect: unknown, r: Response): void {
    const tok = typeof redirect === 'string' ? /#token=(.+)$/.exec(redirect)?.[1] : undefined;
    if (tok && cookieHeader(r)) this.m.set(tok, cookieHeader(r));
  }
  for(token: string | undefined): Record<string, string> {
    const c = token ? this.m.get(token) : undefined;
    return c ? { cookie: c } : {};
  }
}
