#!/usr/bin/env node
// The live AutoFill test's helper (scripts/ios-autofill-live.sh, ios/DreamshiftUITests/AutoFillLiveTests.swift):
//   seed   puts a free vault with two logins of a Google-like sign-in (two accounts, one with a one-time code) into the
//          test server, as the person (POST /api/passwords/vault|item|favorite on the web port).
//   serve  the sign-in pages Safari opens (HTTPS, accounts.example.com: email, then password, then a 6-digit code;
//          every step's posted values are kept) and the test's control port on 127.0.0.1: Face ID match/no match in
//          the simulator (xcrun simctl spawn … notifyutil), the posted values, the expected one-time code, and the
//          server's state (the person's settings, the vault's items) to check that the phone's switches and uses
//          reached it. Example data only.
import { execFile } from 'node:child_process';
import { createHmac } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';

const env = process.env;
const WEB = env.AF_WEB ?? 'http://127.0.0.1:5290';
const DATA = env.AF_DATA ?? '';
const DEV = env.AF_DEVICE ?? 'booted';
const CONTROL = Number(env.AF_CONTROL_PORT ?? 5298);
const SITE_PORT = Number(env.AF_SITE_PORT ?? 443);
// RFC 6238's SHA-1 test seed "12345678901234567890" in base32: a public test vector, no secret.
export const OTP_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
export const ACCOUNTS = [
  { title: 'accounts.example.com', url: 'https://accounts.example.com', username: 'alice@example.com', password: 'Alice-pass-4821!', otp: `otpauth://totp/Example:alice@example.com?secret=${OTP_SECRET}&issuer=Example`, favorite: true },
  { title: 'accounts.example.com', url: 'https://accounts.example.com', username: 'bob.work@example.com', password: 'Bob-pass-7730!' },
];
const VAULT = 'Personal';

async function api(method, p, body) {
  const res = await fetch(`${WEB}${p}`, {
    method,
    headers: { 'x-taskdesk': '1', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  if (!res.ok) throw new Error(`${method} ${p}: ${res.status} ${typeof json === 'string' ? json.slice(0, 300) : JSON.stringify(json).slice(0, 300)}`);
  return json;
}

function base32(s) {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let buf = 0;
  const out = [];
  for (const c of s.replace(/[\s=-]/g, '').toUpperCase()) {
    buf = ((buf << 5) | abc.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((buf >> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function totp(secret, at = Date.now(), period = 30) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / period)));
  const h = createHmac('sha1', base32(secret)).update(counter).digest();
  const o = h[h.length - 1] & 0x0f;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, '0');
}

async function seed() {
  const out = { vault: null, items: [] };
  for (let i = 0; i < 120; i++) {
    if (await fetch(`${WEB}/api/settings`, { headers: { 'x-taskdesk': '1' } }).then((r) => r.ok, () => false)) break;
    await new Promise((r) => setTimeout(r, 500));
  }
  const { vault } = await api('POST', '/api/passwords/vault', { name: VAULT, level: 'free' });
  out.vault = vault.slug;
  for (const a of ACCOUNTS) {
    const { item } = await api('POST', '/api/passwords/item', { slug: vault.slug, kind: 'login', title: a.title, urls: [a.url], username: a.username, password: a.password, ...(a.otp ? { otp: a.otp } : {}) });
    if (a.favorite) await api('POST', '/api/passwords/favorite', { slug: vault.slug, id: item.id, favorite: true });
    out.items.push({ id: item.id, username: a.username, otp: !!a.otp });
  }
  console.log(JSON.stringify(out));
}

// ---------- the sign-in pages ----------

const page = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>
<style>body{font:17px -apple-system,system-ui;margin:0;padding:32px 24px;color:#202124}h1{font-weight:400;font-size:26px;margin:16px 0 8px}p{color:#5f6368}
label{display:block;margin:24px 0 6px;color:#5f6368;font-size:14px}input{width:100%;box-sizing:border-box;font-size:18px;padding:14px;border:1px solid #dadce0;border-radius:6px}
button{margin-top:28px;float:right;background:#1a73e8;color:#fff;border:0;border-radius:20px;padding:10px 24px;font-size:16px}.logo{font-size:22px;color:#1a73e8;font-weight:600}</style></head>
<body><div class="logo">Example Accounts</div>${body}</body></html>`;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const posted = [];

function form(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (d) => (b += d));
    req.on('end', () => resolve(Object.fromEntries(new URLSearchParams(b))));
  });
}

async function site(req, res) {
  const url = new URL(req.url, 'https://accounts.example.com');
  const send = (html) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(html);
  };
  if (url.pathname === '/' || url.pathname === '/signin') {
    return send(page('Sign in', `<h1>Sign in</h1><p>Use your Example Account</p><form method="post" action="/password">
<label for="identifier">Email or phone</label><input id="identifier" name="identifier" type="email" autocomplete="username" autocapitalize="none" spellcheck="false">
<button id="next" type="submit">Next</button></form>`));
  }
  if (url.pathname === '/password' && req.method === 'POST') {
    const f = await form(req);
    posted.push({ step: 'email', identifier: f.identifier ?? '', at: Date.now() });
    return send(page('Password', `<h1>Welcome</h1><p>${esc(f.identifier)}</p><form method="post" action="/code">
<input type="email" name="identifier" value="${esc(f.identifier)}" autocomplete="username" style="display:none" aria-hidden="true">
<label for="password">Enter your password</label><input id="password" name="password" type="password" autocomplete="current-password">
<button id="next" type="submit">Next</button></form>`));
  }
  if (url.pathname === '/code' && req.method === 'POST') {
    const f = await form(req);
    posted.push({ step: 'password', identifier: f.identifier ?? '', password: f.password ?? '', at: Date.now() });
    return send(page('2-Step Verification', `<h1>2-Step Verification</h1><p>Get a verification code from your authenticator app</p><form method="post" action="/done">
<label for="otp">Enter code</label><input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6">
<button id="next" type="submit">Next</button></form>`));
  }
  if (url.pathname === '/done' && req.method === 'POST') {
    const f = await form(req);
    posted.push({ step: 'code', otp: f.otp ?? '', at: Date.now() });
    return send(page('Signed in', `<h1>Signed in</h1><p>Code ${esc(f.otp)} accepted.</p>`));
  }
  res.writeHead(404);
  res.end('Not found');
}

// ---------- the test's control port ----------

let matches = 0;
const run = (args) =>
  new Promise((resolve) => execFile('xcrun', args, { timeout: 20_000 }, (err, stdout, stderr) => resolve({ ok: !err, out: `${stdout}${stderr}`.trim() })));

async function control(req, res) {
  const url = new URL(req.url, `http://127.0.0.1:${CONTROL}`);
  const json = (code, v) => {
    res.writeHead(code, { 'content-type': 'application/json' });
    res.end(JSON.stringify(v));
  };
  try {
    switch (url.pathname) {
      case '/faceid/match':
      case '/faceid/nomatch': {
        const name = url.pathname.endsWith('nomatch') ? 'com.apple.BiometricKit_Sim.pearl.nomatch' : 'com.apple.BiometricKit_Sim.pearl.match';
        const r = await run(['simctl', 'spawn', DEV, 'notifyutil', '-p', name]);
        if (name.endsWith('.match')) matches++;
        console.log(`[helper] Face ID ${url.pathname.slice(8)} (${matches} matches so far)${r.ok ? '' : `: ${r.out}`}`);
        return json(r.ok ? 200 : 500, { ok: r.ok, matches, out: r.out });
      }
      case '/faceid/count':
        return json(200, { matches });
      case '/state':
        return json(200, { posted });
      case '/reset':
        posted.length = 0;
        return json(200, { ok: true });
      case '/totp': {
        const now = Date.now();
        return json(200, { now: totp(OTP_SECRET, now), prev: totp(OTP_SECRET, now - 30_000), next: totp(OTP_SECRET, now + 30_000), left: 30 - (Math.floor(now / 1000) % 30) });
      }
      case '/settings': {
        const s = JSON.parse(fs.readFileSync(path.join(DATA, 'settings.json'), 'utf8'));
        return json(200, { autoSignIn: s.autoSignIn ?? null, noAutoSignIn: s.noAutoSignIn ?? [] });
      }
      case '/items': {
        const slug = url.searchParams.get('vault') ?? 'personal';
        return json(200, await api('GET', `/api/passwords/${encodeURIComponent(slug)}/items`));
      }
      case '/log':
        console.log(`[test] ${url.searchParams.get('m') ?? ''}`);
        return json(200, { ok: true });
      default:
        return json(404, { error: 'Not found' });
    }
  } catch (e) {
    return json(500, { error: e.message });
  }
}

async function serve() {
  const cert = fs.readFileSync(env.AF_CERT);
  const key = fs.readFileSync(env.AF_KEY);
  await new Promise((resolve, reject) => https.createServer({ cert, key }, (req, res) => void site(req, res)).once('error', reject).listen(SITE_PORT, '127.0.0.1', resolve));
  await new Promise((resolve, reject) => http.createServer((req, res) => void control(req, res)).once('error', reject).listen(CONTROL, '127.0.0.1', resolve));
  console.log(`[helper] sign-in pages on https://accounts.example.com:${SITE_PORT}, control on http://127.0.0.1:${CONTROL}`);
}

const cmd = process.argv[2];
if (cmd === 'seed') await seed();
else if (cmd === 'serve') await serve();
else if (cmd === 'totp') console.log(totp(OTP_SECRET));
else {
  console.error('usage: ios-autofill-live.mjs seed|serve|totp');
  process.exit(2);
}
