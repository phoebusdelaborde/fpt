#!/usr/bin/env node
'use strict';
/*
 * WebFTP – serveur Node.js pur (aucune dépendance npm).
 * Sert index.html et fait le pont HTTP <-> FTP (le navigateur ne peut pas ouvrir de socket TCP).
 *
 * Lancer :   node server.js
 * Variables : PORT (3000)          – Render la fournit automatiquement
 *             HOST                 – 0.0.0.0 si PORT est défini (hébergeur), sinon 127.0.0.1
 *             AUTH_USER/AUTH_PASS  – protège toute l'interface (Basic Auth). OBLIGATOIRE si le serveur est public.
 *             FTP_ALLOW            – hôtes FTP autorisés, séparés par des virgules (vide = tous)
 *             MAX_UPLOAD_MB (200)
 */
const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1');
const PUBLIC = HOST !== '127.0.0.1' && HOST !== 'localhost' && HOST !== '::1';
const ALLOW = (process.env.FTP_ALLOW || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const MAX_UPLOAD = (+process.env.MAX_UPLOAD_MB || 200) * 1048576;
const IDLE_MS = 15 * 60 * 1000;
const AUTH_USER = process.env.AUTH_USER || '';
const AUTH_PASS = process.env.AUTH_PASS || '';

// comparaison à temps constant (hash pour égaliser les longueurs)
const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const same = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
function authOk(req) {
  if (!AUTH_USER || !AUTH_PASS) return true;
  const m = /^Basic\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!m) return false;
  const dec = Buffer.from(m[1], 'base64').toString('utf8');
  const i = dec.indexOf(':');
  if (i < 0) return false;
  const okU = same(dec.slice(0, i), AUTH_USER), okP = same(dec.slice(i + 1), AUTH_PASS);
  return okU && okP;
}

/* ───────────────────────── Client FTP ───────────────────────── */

const errText = r => r.text.replace(/^\d{3}[ -]/gm, '').trim() || ('Erreur FTP ' + r.code);

class FTPClient {
  constructor() {
    this.buf = '';
    this.pending = null;
    this.replies = [];
    this.waiters = [];
    this.closed = null;
    this.sock = null;
    this.host = '';
  }

  open(host, port) {
    this.host = host;
    return new Promise((resolve, reject) => {
      const s = (this.sock = net.createConnection({ host, port }));
      s.setEncoding('utf8');
      s.setTimeout(20000); // délai de connexion, levé une fois connecté
      s.once('connect', () => s.setTimeout(0));
      s.on('data', d => this._data(d));
      s.on('error', e => { this._close(e); reject(e); });
      s.on('close', () => this._close(new Error('Connexion fermée par le serveur')));
      s.on('timeout', () => s.destroy(new Error('Délai de connexion dépassé')));
      this.reply().then(r => (r.code === 220 ? resolve(r) : reject(new Error(errText(r)))), reject);
    });
  }

  _data(d) {
    this.buf += d;
    let i;
    while ((i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i).replace(/\r$/, '');
      this.buf = this.buf.slice(i + 1);
      if (this.pending) {
        this.pending.lines.push(line);
        if (line.startsWith(this.pending.code + ' ')) { this._deliver(this.pending); this.pending = null; }
      } else {
        const m = /^(\d{3})([ -])/.exec(line);
        if (!m) continue;
        if (m[2] === '-') this.pending = { code: m[1], lines: [line] };
        else this._deliver({ code: m[1], lines: [line] });
      }
    }
  }

  _deliver(p) {
    const r = { code: +p.code, text: p.lines.join('\n') };
    const w = this.waiters.shift();
    if (w) w.resolve(r); else this.replies.push(r);
  }

  _close(e) {
    if (this.closed) return;
    this.closed = e;
    for (const w of this.waiters.splice(0)) w.reject(e);
  }

  reply() {
    if (this.replies.length) return Promise.resolve(this.replies.shift());
    if (this.closed) return Promise.reject(this.closed);
    return new Promise((resolve, reject) => this.waiters.push({ resolve, reject }));
  }

  cmd(c) {
    if (/[\r\n\0]/.test(c)) return Promise.reject(new Error('Commande invalide'));
    if (this.closed) return Promise.reject(this.closed);
    this.sock.write(c + '\r\n');
    return this.reply();
  }

  async ok(c) {
    const r = await this.cmd(c);
    if (r.code >= 400) throw new Error(errText(r));
    return r;
  }

  async login(user, pass) {
    let r = await this.cmd('USER ' + user);
    if (r.code === 331) r = await this.cmd('PASS ' + pass);
    if (r.code !== 230) throw new Error(errText(r));
    await this.cmd('TYPE I');
    await this.cmd('OPTS UTF8 ON').catch(() => {});
  }

  async pwd() {
    const r = await this.cmd('PWD');
    const m = /"((?:[^"]|"")*)"/.exec(r.text);
    return m ? m[1].replace(/""/g, '"') : '/';
  }

  async dataConn() {
    let port;
    let r = await this.cmd('EPSV');
    if (r.code === 229) {
      port = +/\(\|\|\|(\d+)\|\)/.exec(r.text)[1];
    } else {
      r = await this.cmd('PASV');
      if (r.code !== 227) throw new Error(errText(r));
      const m = /(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/.exec(r.text);
      if (!m) throw new Error('Réponse PASV illisible');
      port = (+m[5]) * 256 + (+m[6]);
    }
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ host: this.host, port });
      s.setTimeout(30000, () => s.destroy(new Error('Délai de transfert dépassé')));
      s.once('connect', () => { s.removeListener('error', reject); resolve(s); });
      s.once('error', reject);
    });
  }

  /** Lance une commande avec connexion de données. upload = Buffer pour un envoi. */
  async transfer(cmd, upload) {
    const s = await this.dataConn();
    const chunks = [];
    const ended = new Promise((resolve, reject) => {
      s.on('error', reject);
      if (upload) { s.on('finish', resolve); s.resume(); }
      else { s.on('data', c => chunks.push(c)); s.on('end', resolve); }
    });
    ended.catch(() => {});
    let r;
    try { r = await this.cmd(cmd); } catch (e) { s.destroy(); throw e; }
    if (r.code >= 400) { s.destroy(); throw new Error(errText(r)); }
    if (upload) s.end(upload);
    await ended;
    const f = await this.reply();
    if (f.code >= 400) throw new Error(errText(f));
    return Buffer.concat(chunks);
  }

  async list(p) {
    await this.ok('CWD ' + p);
    let raw = null, mlsd = false;
    try { raw = await this.transfer('MLSD'); mlsd = true; } catch (e) { if (this.closed) throw e; }
    if (raw === null) {
      try { raw = await this.transfer('LIST -a'); } catch (e) { if (this.closed) throw e; raw = await this.transfer('LIST'); }
    }
    const txt = raw.toString('utf8');
    return mlsd ? parseMlsd(txt) : parseList(txt);
  }

  retr(p) { return this.transfer('RETR ' + p); }
  stor(p, buf) { return this.transfer('STOR ' + p, buf); }
  mkd(p) { return this.ok('MKD ' + p); }
  dele(p) { return this.ok('DELE ' + p); }
  rmd(p) { return this.ok('RMD ' + p); }
  async rename(a, b) {
    const r = await this.cmd('RNFR ' + a);
    if (r.code !== 350) throw new Error(errText(r));
    await this.ok('RNTO ' + b);
  }

  async rmrf(p, isDir) {
    if (!isDir) return this.dele(p);
    for (const it of await this.list(p)) await this.rmrf(joinPath(p, it.name), it.isDir && !it.link);
    return this.rmd(p);
  }

  quit() {
    if (!this.sock) return;
    try { this.sock.write('QUIT\r\n'); } catch {}
    setTimeout(() => this.sock.destroy(), 200);
  }
}

const joinPath = (a, b) => a.replace(/\/+$/, '') + '/' + b;

function parseMod(s) {
  const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)/.exec(s);
  return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : null;
}

function parseMlsd(txt) {
  const out = [];
  for (const line of txt.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const i = line.indexOf(' ');
    const facts = line.slice(0, i), name = line.slice(i + 1);
    const f = {};
    for (const kv of facts.split(';')) {
      const j = kv.indexOf('=');
      if (j > 0) f[kv.slice(0, j).toLowerCase()] = kv.slice(j + 1);
    }
    const t = (f.type || '').toLowerCase();
    if (t === 'cdir' || t === 'pdir' || name === '.' || name === '..') continue;
    out.push({
      name,
      isDir: t === 'dir',
      link: t.includes('os.unix=slink'),
      size: +f.size || 0,
      mtime: f.modify ? parseMod(f.modify) : null,
      perms: f['unix.mode'] || f.perm || '',
    });
  }
  return out;
}

const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

function parseList(txt) {
  const out = [];
  const now = Date.now();
  for (const line of txt.split(/\r?\n/)) {
    if (!line.trim() || /^total\s/i.test(line)) continue;
    let m = /^([\-dlcbps])([rwxsStT\-]{9})[+@.]?\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\w{3})\s+(\d{1,2})\s+(\d{4}|\d{1,2}:\d\d)\s+(.+)$/.exec(line);
    if (m) {
      let name = m[7], link = false;
      if (m[1] === 'l') { link = true; name = name.split(' -> ')[0]; }
      if (name === '.' || name === '..') continue;
      const mon = MON[m[4].toLowerCase()];
      let t = null;
      if (mon !== undefined) {
        if (m[6].includes(':')) {
          const [hh, mi] = m[6].split(':').map(Number);
          let y = new Date().getUTCFullYear();
          t = Date.UTC(y, mon, +m[5], hh, mi);
          if (t > now + 86400000) t = Date.UTC(y - 1, mon, +m[5], hh, mi);
        } else t = Date.UTC(+m[6], mon, +m[5]);
      }
      out.push({ name, isDir: m[1] === 'd' || link, link, size: +m[3], mtime: t, perms: m[1] + m[2] });
      continue;
    }
    m = /^(\d\d)-(\d\d)-(\d\d)\s+(\d\d):(\d\d)([AP]M)\s+(<DIR>|\d+)\s+(.+)$/.exec(line);
    if (m) {
      let hh = +m[4] % 12; if (m[6] === 'PM') hh += 12;
      const yy = +m[3]; const y = yy < 70 ? 2000 + yy : 1900 + yy;
      out.push({ name: m[8], isDir: m[7] === '<DIR>', link: false, size: m[7] === '<DIR>' ? 0 : +m[7], mtime: Date.UTC(y, +m[1] - 1, +m[2], hh, +m[5]), perms: '' });
    }
  }
  return out;
}

/* ───────────────────────── Sessions ───────────────────────── */

const sessions = new Map();
const run = (s, fn) => { const p = s.q.then(fn); s.q = p.catch(() => {}); return p; };

setInterval(() => {
  const now = Date.now();
  for (const [id, s] of sessions) {
    if (s.ftp.closed || now - s.last > IDLE_MS) { s.ftp.quit(); sessions.delete(id); }
    else run(s, () => s.ftp.cmd('NOOP')).catch(() => {});
  }
}, 60000).unref();

/* ───────────────────────── HTTP ───────────────────────── */

class HttpError extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }

function json(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', c => {
      n += c.length;
      if (n > limit) { reject(new HttpError('Fichier trop volumineux', 413)); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const ct = req.headers['content-type'] || '';
  if (!ct.includes('application/json')) throw new HttpError('Content-Type invalide', 415);
  const b = await readBody(req, 1 << 20);
  try { return JSON.parse(b.toString('utf8') || '{}'); } catch { throw new HttpError('JSON invalide'); }
}

const sane = p => {
  if (typeof p !== 'string' || !p || /[\r\n\0]/.test(p)) throw new HttpError('Chemin invalide');
  return p;
};

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');

    // sonde de santé pour Render (sans authentification, ne révèle rien)
    if (u.pathname === '/healthz') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('ok'); }

    if (!authOk(req)) {
      res.writeHead(401, { 'www-authenticate': 'Basic realm="WebFTP", charset="UTF-8"', 'content-type': 'text/plain; charset=utf-8' });
      return res.end('Authentification requise');
    }

    if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) {
      const html = fs.readFileSync(path.join(__dirname, 'index.html'));
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-content-type-options': 'nosniff' });
      return res.end(html);
    }
    if (!u.pathname.startsWith('/api/')) throw new HttpError('Introuvable', 404);

    // Protection CSRF / appels depuis un autre site
    if (req.headers.origin) {
      let oh = ''; try { oh = new URL(req.headers.origin).host; } catch {}
      if (oh !== req.headers.host) throw new HttpError('Origine refusée', 403);
    }

    if (u.pathname === '/api/ping') return json(res, 200, { ok: true, allow: ALLOW });

    if (u.pathname === '/api/connect' && req.method === 'POST') {
      const b = await readJson(req);
      const host = String(b.host || '').trim();
      const port = Math.floor(+b.port || 21);
      const user = String(b.user || 'anonymous');
      const pass = String(b.pass ?? '');
      if (!host || /[\s\r\n\0\/]/.test(host)) throw new HttpError('Hôte invalide');
      if (port < 1 || port > 65535) throw new HttpError('Port invalide');
      if (/[\r\n\0]/.test(user + pass)) throw new HttpError('Identifiants invalides');
      if (ALLOW.length && !ALLOW.includes(host.toLowerCase())) throw new HttpError('Hôte non autorisé par le serveur', 403);
      if (sessions.size >= 20) throw new HttpError('Trop de sessions ouvertes', 429);
      const ftp = new FTPClient();
      try {
        await ftp.open(host, port);
        await ftp.login(user, pass);
        const pwd = await ftp.pwd();
        const sid = crypto.randomBytes(24).toString('hex');
        sessions.set(sid, { ftp, q: Promise.resolve(), last: Date.now() });
        return json(res, 200, { sid, pwd });
      } catch (e) {
        ftp.quit();
        throw new HttpError('Connexion impossible : ' + e.message);
      }
    }

    const sid = req.headers['x-session'] || u.searchParams.get('s');
    const s = sessions.get(sid);
    if (!s) throw new HttpError('Session expirée, reconnectez-vous', 401);
    if (s.ftp.closed) { sessions.delete(sid); throw new HttpError('Connexion perdue, reconnectez-vous', 401); }
    s.last = Date.now();

    if (u.pathname === '/api/disconnect') {
      s.ftp.quit(); sessions.delete(sid);
      return json(res, 200, { ok: true });
    }

    if (u.pathname === '/api/download' && req.method === 'GET') {
      const p = sane(u.searchParams.get('path'));
      const buf = await run(s, () => s.ftp.retr(p));
      const hdr = { 'content-type': 'application/octet-stream', 'content-length': buf.length, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' };
      if (u.searchParams.get('dl')) hdr['content-disposition'] = "attachment; filename*=UTF-8''" + encodeURIComponent(path.posix.basename(p));
      res.writeHead(200, hdr);
      return res.end(buf);
    }

    if (u.pathname === '/api/upload' && req.method === 'PUT') {
      const p = sane(u.searchParams.get('path'));
      const body = await readBody(req, MAX_UPLOAD);
      await run(s, () => s.ftp.stor(p, body));
      return json(res, 200, { ok: true });
    }

    if (req.method !== 'POST') throw new HttpError('Méthode non supportée', 405);
    const b = await readJson(req);

    switch (u.pathname) {
      case '/api/list': {
        const items = await run(s, () => s.ftp.list(sane(b.path)));
        return json(res, 200, { items });
      }
      case '/api/mkdir':
        await run(s, () => s.ftp.mkd(sane(b.path)));
        return json(res, 200, { ok: true });
      case '/api/delete':
        await run(s, () => s.ftp.rmrf(sane(b.path), !!b.isDir));
        return json(res, 200, { ok: true });
      case '/api/rename':
        await run(s, () => s.ftp.rename(sane(b.from), sane(b.to)));
        return json(res, 200, { ok: true });
    }
    throw new HttpError('Introuvable', 404);
  } catch (e) {
    if (!res.headersSent) json(res, e.status || 400, { error: e.message });
    else res.end();
  }
});

if (require.main === module) {
  if (PUBLIC && !(AUTH_USER && AUTH_PASS) && process.env.ALLOW_NO_AUTH !== '1') {
    console.error('Refus de démarrer : serveur public sans authentification.\nDéfinissez AUTH_USER et AUTH_PASS (variables d\'environnement).');
    process.exit(1);
  }
  server.listen(PORT, HOST, () => {
    console.log(`WebFTP prêt : http://${HOST}:${PORT}`);
    if (PUBLIC && !ALLOW.length) console.log('⚠  FTP_ALLOW est vide : n\'importe quel hôte FTP est joignable depuis ce serveur.');
  });
}

module.exports = { FTPClient, parseList, parseMlsd };
