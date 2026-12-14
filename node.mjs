// The Node http adapter. A property with a plain server wires three methods and
// is done.
import {
  resolveConfig, completeSignIn, readSession, revoked, endSessionUrl, cookieName, memberPass,
  needsPassUpgrade, startSignIn, UPGRADE_COOKIE, QUIET_COOKIE, QUIET_SECONDS,
} from './core.mjs';

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function originOf(req) {
  const proto = req.headers['x-forwarded-proto'] || (req.socket && req.socket.encrypted ? 'https' : 'http');
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  return `${proto}://${host}`;
}

const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// The reason is for whoever builds the app; the member is told only what they
// need, and that their account is fine.
const ERROR_PAGE = (retry, reason) => `<!doctype html><meta charset="utf-8">
<title>Sign-in could not be completed</title>
<style>body{font:15px/1.6 ui-sans-serif,system-ui,sans-serif;color:#111;background:#fafafa;display:flex;min-height:100dvh;align-items:center;justify-content:center;margin:0}main{max-width:26rem;text-align:center;padding:2rem}a{color:#211AFF}</style>
<main><h1 style="font-size:1.1rem">Sign-in could not be completed</h1>
<p style="color:#6b7280">Nothing is wrong with your account. <a href="${retry}">Try again</a>.</p>
<p style="color:#9ca3af;font-size:12px">${escapeHtml(reason)}</p></main>`;

export function sandboxAuth(overrides = {}) {
  const cfg = resolveConfig(overrides);

  function clearTx(secure) {
    return `${cfg.txCookie}=; Path=/; Max-Age=0; SameSite=Lax${secure ? '; Secure' : ''}`;
  }

  return {
    cfg,

    // Mount at the callback path you registered with auth.
    async handleCallback(req, res) {
      const origin = originOf(req);
      const secure = origin.startsWith('https://');
      const query = Object.fromEntries(new URL(req.url, origin).searchParams);
      const result = await completeSignIn({
        cfg,
        query,
        cookies: parseCookies(req),
        redirectUri: `${origin}${cfg.callbackPath}`,
      });

      const sessionCookie = (token) => `${cookieName(cfg, secure)}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${cfg.sessionTtl}${secure ? '; Secure' : ''}`;

      // A quiet sign-in that didn't work: not signed in to Sandbox here. On to
      // where they were going, without the session that had ended.
      if (result.error && result.quiet) {
        res.statusCode = 302;
        res.setHeader('set-cookie', [
          `${cookieName(cfg, true)}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure`,
          `${cookieName(cfg, false)}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`,
          clearTx(secure),
        ]);
        res.setHeader('location', result.next);
        res.end();
        return;
      }

      // A quiet sign-in worked, but couldn't ask to stay signed in: keep the
      // session it made and go once more through auth for that.
      if (result.quiet && !result.error) {
        const again = await startSignIn(cfg, { origin, next: result.next });
        res.statusCode = 302;
        res.setHeader('set-cookie', [
          sessionCookie(result.token),
          `${cfg.txCookie}=${again.tx}; Max-Age=600; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`,
        ]);
        res.setHeader('location', again.url);
        res.end();
        return;
      }

      if (result.error) {
        res.statusCode = 400;
        res.setHeader('content-type', 'text/html; charset=utf-8');
        res.setHeader('set-cookie', clearTx(secure));
        res.end(ERROR_PAGE(overrides.retryPath || '/', result.error));
        return;
      }

      res.statusCode = 302;
      res.setHeader('set-cookie', [sessionCookie(result.token), clearTx(secure)]);
      res.setHeader('location', result.next);
      res.end();
    },

    // The verified member, or null.
    async getSession(req) {
      const cookies = parseCookies(req);
      // An empty cookie is no cookie: a stale empty one under the https name
      // must not hide the real session under the other.
      const session = await readSession(cfg, cookies[cookieName(cfg, true)] || cookies[cookieName(cfg, false)] || null);
      // A session the member has since signed out of Sandbox is no session here.
      if (session && await revoked(cfg, session)) return null;
      return session;
    },

    // The member pass, for calling the directory as this member, renewed
    // when it has run out — the session cookie is updated on `res`.
    async getMemberPass(req, res) {
      const cookies = parseCookies(req);
      const secure = Boolean(cookies[cookieName(cfg, true)]);
      const token = cookies[cookieName(cfg, secure)];
      if (!token) return null;
      const renewed = await memberPass(cfg, token, { renew: true });
      if (renewed.token) {
        res.appendHeader('set-cookie',
          `${cookieName(cfg, secure)}=${renewed.token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${cfg.sessionTtl}${secure ? '; Secure' : ''}`);
      }
      return renewed.pass;
    },

    // Signed in before the member pass could renew: once per session, on a
    // page load, a quick trip through auth to pick up a refresh token. Call
    // it at the top of a page handler; when it returns true it has answered
    // with a redirect, and the handler should stop there.
    async upgradePass(req, res) {
      if (req.method !== 'GET' || !(req.headers.accept ?? '').includes('text/html')) return false;
      const cookies = parseCookies(req);
      if (cookies[UPGRADE_COOKIE]) return false;
      const secure = Boolean(cookies[cookieName(cfg, true)]);
      const token = cookies[cookieName(cfg, secure)];
      if (!token || !(await needsPassUpgrade(cfg, token))) return false;
      const origin = originOf(req);
      const { url, tx } = await startSignIn(cfg, { origin, next: req.url });
      const flags = `; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
      res.statusCode = 302;
      res.setHeader('set-cookie', [
        `${cfg.txCookie}=${tx}; Max-Age=600${flags}`,
        `${UPGRADE_COOKIE}=1; Max-Age=${cfg.sessionTtl}${flags}`,
      ]);
      res.setHeader('location', url);
      res.end();
      return true;
    },

    // A session that has ended — from before a Sandbox sign-out, or no longer
    // valid — gets one quiet trip through auth, which signs the member straight
    // back in if they are still signed in to Sandbox there. Call it where a
    // page handler finds no session, before sending anyone to log in; when it
    // returns true it has answered with a redirect, and the handler should
    // stop there. Comes back to the same page either way.
    async resumeSignIn(req, res) {
      if (req.method !== 'GET' || !(req.headers.accept ?? '').includes('text/html')) return false;
      const cookies = parseCookies(req);
      if (cookies[QUIET_COOKIE]) return false;
      const token = cookies[cookieName(cfg, true)] || cookies[cookieName(cfg, false)];
      if (!token) return false;
      const session = await readSession(cfg, token);
      if (session && !(await revoked(cfg, session))) return false;
      const origin = originOf(req);
      const secure = origin.startsWith('https://');
      const { url, tx } = await startSignIn(cfg, { origin, next: req.url, quiet: true });
      const flags = `; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
      res.statusCode = 302;
      res.setHeader('set-cookie', [
        `${cfg.txCookie}=${tx}; Max-Age=600${flags}`,
        `${QUIET_COOKIE}=1; Max-Age=${QUIET_SECONDS}${flags}`,
      ]);
      res.setHeader('location', url);
      res.end();
      return true;
    },

    // Ends the local session; returns the auth sign-out URL to offer.
    signOut(req, res) {
      const origin = originOf(req);
      res.setHeader('set-cookie', [
        `${cookieName(cfg, true)}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure`,
        `${cookieName(cfg, false)}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`,
      ]);
      return endSessionUrl(cfg, `${origin}/`);
    },
  };
}
