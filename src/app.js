'use strict';
const path = require('path');
const express = require('express');
const C = require('./crypto');
const A = require('./auth');
const dbmod = require('./db');

class HttpError extends Error { constructor(status, code, message, extra) { super(message); this.status = status; this.code = code; this.extra = extra; } }
const bad = (m, code = 'BAD_REQUEST') => new HttpError(400, code, m);
const now = () => Math.floor(Date.now() / 1000);
const pad = (n, w) => String(n).padStart(w, '0');
const boxOf = (centreId) => 'BX-' + pad(centreId, 4);
const int = (v, name, min, max) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw bad(`${name} must be a whole number from ${min} to ${max}`);
  return n;
};
const str = (v, name, max = 200) => {
  if (typeof v !== 'string' || !v.trim()) throw bad(`${name} is required`);
  if (v.length > max) throw bad(`${name} is too long (max ${max})`);
  return v.trim();
};

function createApp(opts = {}) {
  const { db, get, set } = dbmod.open(opts.dbPath);
  const app = express();
  app.disable('x-powered-by');
  const KEYS = new Map(); // jobId -> data key, in memory only, never written to disk

  /* ---------- custody log (hash chain + board mirror) ---------- */
  const chainHash = (r) => C.sha256(Buffer.from([r.seq, r.ts, r.box, r.event, r.detail, r.prev_hash].join('|')));
  // The newest entry ever written. Kept outside the log so a deleted tail never has its number reused.
  function chainHead() {
    const saved = get('custody_head');
    if (saved) return JSON.parse(saved);
    // Databases created before custody_head existed: take the newest of the log and the mirror.
    return db.prepare('SELECT seq,hash FROM (SELECT seq,hash,1 src FROM custody UNION ALL SELECT seq,hash,0 src FROM custody_mirror) ORDER BY seq DESC, src LIMIT 1').get();
  }
  const appendCustody = db.transaction((box, event, detail = '') => {
    const last = chainHead();
    const row = { seq: (last?.seq || 0) + 1, ts: now(), box, event, detail, prev_hash: last?.hash || 'GENESIS' };
    row.hash = chainHash(row);
    db.prepare('INSERT INTO custody(seq,ts,box,event,detail,prev_hash,hash) VALUES(@seq,@ts,@box,@event,@detail,@prev_hash,@hash)').run(row);
    set('custody_head', JSON.stringify({ seq: row.seq, hash: row.hash }));
    if (get('mirror_online') === '1') mirrorRow(row);
    return row;
  });
  const mirrorRow = (r) => db.prepare('INSERT OR IGNORE INTO custody_mirror(seq,ts,box,event,detail,prev_hash,hash,mirrored_at) VALUES(?,?,?,?,?,?,?,?)')
    .run(r.seq, r.ts, r.box, r.event, r.detail, r.prev_hash, r.hash, now());
  const syncMirror = () => {
    const rows = db.prepare('SELECT * FROM custody WHERE seq NOT IN (SELECT seq FROM custody_mirror) ORDER BY seq').all();
    rows.forEach(mirrorRow);
    return rows.length;
  };
  function verifyChain() {
    const rows = db.prepare('SELECT * FROM custody ORDER BY seq').all();
    const mirror = new Map(db.prepare('SELECT * FROM custody_mirror').all().map((m) => [m.seq, m]));
    const problems = [];
    let prev = 'GENESIS', expectSeq = 1;
    const have = new Set();
    for (const r of rows) {
      have.add(r.seq);
      if (r.seq !== expectSeq) problems.push({ seq: r.seq, kind: 'gap', message: `Entries ${expectSeq}–${r.seq - 1} are missing from the log.` });
      expectSeq = r.seq + 1;
      if (r.prev_hash !== prev) problems.push({ seq: r.seq, kind: 'broken_link', message: 'Previous-hash does not match the entry before it.' });
      if (chainHash(r) !== r.hash) problems.push({ seq: r.seq, kind: 'altered', message: 'Stored hash does not match the entry contents.' });
      const m = mirror.get(r.seq);
      if (m && m.hash !== r.hash) problems.push({ seq: r.seq, kind: 'mirror_mismatch', message: 'The board mirror holds a different version of this entry.' });
      prev = r.hash;
    }
    for (const [seq] of mirror) if (!have.has(seq)) problems.push({ seq, kind: 'deleted', message: 'Entry exists in the board mirror but not in the log.' });
    const unmirrored = rows.filter((r) => !mirror.has(r.seq)).length;
    const reported = new Set(rows.map((r) => r.box));
    const silent = db.prepare('SELECT id FROM centres WHERE active=1').all().map((c) => boxOf(c.id)).filter((b) => !reported.has(b));
    const seen = new Set(); const uniq = problems.filter((p) => { const k = p.seq + p.kind; if (seen.has(k)) return false; seen.add(k); return true; });
    return { ok: uniq.length === 0, entries: rows.length, mirrored: mirror.size, unmirrored, problems: uniq, silentBoxes: silent };
  }

  /* ---------- middleware ---------- */
  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    });
    next();
  });
  app.use(express.json({ limit: '300kb' }));

  const auth = (...roles) => (req, res, next) => {
    const h = req.get('authorization') || '';
    const p = A.verifyToken(get('token_secret'), h.startsWith('Bearer ') ? h.slice(7) : '');
    if (!p) throw new HttpError(401, 'UNAUTHENTICATED', 'Sign in to continue.');
    const u = db.prepare('SELECT id,username,name,role,centre_id FROM users WHERE id=?').get(p.uid);
    if (!u) throw new HttpError(401, 'UNAUTHENTICATED', 'Account no longer exists.');
    if (roles.length && !roles.includes(u.role)) throw new HttpError(403, 'FORBIDDEN', 'Your role cannot do this.');
    req.user = u;
    next();
  };

  // Failed sign-ins, counted per address+username and per address. A successful sign-in clears
  // only its own address+username counter, so one known password cannot reset the others.
  const attempts = new Map();
  const userLimit = opts.loginLimit || 10, ipLimit = opts.ipLoginLimit || userLimit * 5;
  const counter = (k) => {
    const t = Date.now();
    let a = attempts.get(k);
    if (!a || t > a.reset) { a = { n: 0, reset: t + 15 * 60000 }; attempts.set(k, a); }
    return a;
  };
  const limitLogin = (req, username) => {
    const userKey = JSON.stringify([req.ip, username]);
    const user = counter(userKey), ip = counter(req.ip);
    if (user.n >= userLimit || ip.n >= ipLimit) throw new HttpError(429, 'TOO_MANY_ATTEMPTS', 'Too many sign-in attempts. Try again in 15 minutes.');
    return { fail: () => { user.n++; ip.n++; }, succeed: () => attempts.delete(userKey) };
  };

  const api = express.Router();

  /* ---------- public ---------- */
  api.get('/health', (req, res) => res.json({ ok: true, time: now() }));

  api.get('/public/info', (req, res) => {
    const t = now();
    const next = db.prepare('SELECT id,title,subject,release_at,release_round FROM papers WHERE release_at>? ORDER BY release_at LIMIT 1').get(t);
    res.json({
      serverTime: t, round: C.roundAt(t),
      nextRelease: next ? { paperId: next.id, title: next.title, subject: next.subject, releaseAt: next.release_at, round: next.release_round } : null,
      counts: {
        papers: db.prepare('SELECT COUNT(*) n FROM papers').get().n, centres: db.prepare('SELECT COUNT(*) n FROM centres WHERE active=1').get().n,
        copiesPrinted: db.prepare("SELECT COUNT(*) n FROM copies WHERE status='printed'").get().n, custodyEntries: db.prepare('SELECT COUNT(*) n FROM custody').get().n,
      },
      notices: [
        { date: '2026-12-01', text: 'Demo exam papers are locked to a beacon round and cannot be opened before the release time.' },
        { date: '2026-12-10', text: 'If the internet is down at a centre, enter the 96-character key received by SMS or QR; the system verifies it before use.' },
        { date: '2026-12-15', text: 'Every printed copy carries an invisible centre and printer mark. Leaked text can be traced from its copy.' },
      ],
    });
  });

  api.get('/public/verify-paper/:id', (req, res) => {
    const p = db.prepare('SELECT id,title,subject,release_at,release_round,ct_sha,signature FROM papers WHERE id=?').get(int(req.params.id, 'id', 1, 1e9));
    if (!p) throw new HttpError(404, 'NOT_FOUND', 'No paper with that number.');
    const valid = C.verifyMsg(get('board_pub'), `${p.ct_sha}|${p.release_round}|${p.title}`, p.signature);
    res.json({ id: p.id, title: p.title, subject: p.subject, releaseAt: p.release_at, round: p.release_round, ciphertextSha256: p.ct_sha, signatureValid: valid, boardPublicKey: get('board_pub') });
  });

  api.get('/beacon/info', (req, res) => res.json({ scheme: 'simulated-hmac (demo stand-in for drand quicknet)', genesis: C.GENESIS, periodSeconds: C.PERIOD, currentRound: C.roundAt(now()), signatureBytes: 48, signatureHexLength: 96 }));
  api.get('/beacon/round-for', (req, res) => {
    const at = int(req.query.at, 'at (unix seconds)', C.GENESIS, 4e9);
    res.json({ at, round: C.roundAt(at), publishedAt: C.timeOf(C.roundAt(at)) });
  });
  api.get('/beacon/:round', (req, res) => {
    const r = int(req.params.round, 'round', 1, 1e9);
    const at = C.timeOf(r);
    if (now() < at) throw new HttpError(425, 'ErrTooEarly', `Round ${r} is not published yet.`, { round: r, publishedAt: at, secondsRemaining: at - now() });
    res.json({ round: r, publishedAt: at, signature: C.beaconHex(Buffer.from(get('beacon_secret'), 'hex'), r) });
  });
  api.post('/beacon/verify', (req, res) => {
    const r = int(req.body.round, 'round', 1, 1e9);
    const sig = str(req.body.signature, 'signature', 200).toLowerCase();
    const okShape = /^[0-9a-f]{96}$/.test(sig);
    const valid = okShape && sig === C.beaconHex(Buffer.from(get('beacon_secret'), 'hex'), r) && now() >= C.timeOf(r);
    res.json({ round: r, valid, reason: valid ? 'ok' : (okShape ? 'signature does not match this round' : 'a beacon signature is exactly 96 hex characters') });
  });

  /* ---------- auth ---------- */
  api.post('/auth/login', (req, res) => {
    const username = str(req.body.username, 'username', 60), password = str(req.body.password, 'password', 200);
    const limit = limitLogin(req, username);
    const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
    if (!u || !A.checkPassword(password, u.salt, u.hash)) { limit.fail(); throw new HttpError(401, 'BAD_CREDENTIALS', 'Username or password is wrong.'); }
    limit.succeed();
    const token = A.signToken(get('token_secret'), { uid: u.id });
    res.json({ token, user: { id: u.id, username: u.username, name: u.name, role: u.role, centreId: u.centre_id } });
  });
  api.get('/auth/me', auth(), (req, res) => res.json({ user: { id: req.user.id, username: req.user.username, name: req.user.name, role: req.user.role, centreId: req.user.centre_id } }));

  /* ---------- centres ---------- */
  api.get('/centres', auth(), (req, res) => {
    const rows = db.prepare('SELECT id,name,district,active FROM centres ORDER BY id').all()
      .map((c) => ({ ...c, box: boxOf(c.id), custodyEntries: db.prepare('SELECT COUNT(*) n FROM custody WHERE box=?').get(boxOf(c.id)).n }));
    res.json({ centres: rows });
  });
  api.post('/centres', auth('admin'), (req, res) => {
    const id = int(req.body.id, 'id', 1, 8191), name = str(req.body.name, 'name', 120), district = str(req.body.district, 'district', 60);
    if (db.prepare('SELECT 1 FROM centres WHERE id=?').get(id)) throw new HttpError(409, 'EXISTS', 'A centre with that number already exists.');
    db.prepare('INSERT INTO centres(id,name,district) VALUES(?,?,?)').run(id, name, district);
    appendCustody('BOARD', 'centre registered', `${boxOf(id)} ${name}`);
    res.status(201).json({ id, name, district, box: boxOf(id) });
  });

  /* ---------- papers ---------- */
  const paperMeta = (p) => ({ id: p.id, title: p.title, subject: p.subject, releaseAt: p.release_at, round: p.release_round, status: now() >= p.release_at ? 'released' : 'locked', ciphertextBytes: p.ct.length, ciphertextSha256: p.ct_sha, createdAt: p.created_at });
  api.get('/papers', auth(), (req, res) => res.json({ papers: db.prepare('SELECT * FROM papers ORDER BY release_at DESC').all().map(paperMeta) }));
  api.post('/papers', auth('admin'), (req, res) => {
    const title = str(req.body.title, 'title', 120), subject = str(req.body.subject, 'subject', 80), content = str(req.body.content, 'content', 20000);
    let releaseAt;
    if (req.body.releaseInSeconds != null) releaseAt = now() + int(req.body.releaseInSeconds, 'releaseInSeconds', 5, 90 * 86400);
    else { releaseAt = Math.floor(Date.parse(req.body.releaseAt) / 1000); if (!Number.isFinite(releaseAt) || releaseAt < now() + 5) throw bad('releaseAt must be a valid future date and time'); }
    const round = C.roundAt(releaseAt);
    const { body, wrap } = C.lockPaper(Buffer.from(get('beacon_secret'), 'hex'), round, content);
    const ctSha = C.sha256(body.ct);
    const signature = C.signMsg(get('board_priv'), `${ctSha}|${round}|${title}`);
    const info = db.prepare(`INSERT INTO papers(title,subject,release_at,release_round,ct,iv,tag,wrap_ct,wrap_iv,wrap_tag,ct_sha,signature,created_by,created_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(title, subject, C.timeOf(round), round, body.ct, body.iv, body.tag, wrap.ct, wrap.iv, wrap.tag, ctSha, signature, req.user.id, now());
    appendCustody('BOARD', 'paper locked', `paper ${info.lastInsertRowid} to round ${round}`);
    res.status(201).json(paperMeta(db.prepare('SELECT * FROM papers WHERE id=?').get(info.lastInsertRowid)));
  });
  api.get('/papers/:id/package', auth(), (req, res) => {
    const p = db.prepare('SELECT * FROM papers WHERE id=?').get(int(req.params.id, 'id', 1, 1e9));
    if (!p) throw new HttpError(404, 'NOT_FOUND', 'No paper with that number.');
    res.json({ ...paperMeta(p), ciphertext: p.ct.toString('base64'), signature: p.signature, note: 'Ciphertext only. The paper cannot be read before its round is published.' });
  });

  /* ---------- print box ---------- */
  const paperRow = (id) => { const p = db.prepare('SELECT * FROM papers WHERE id=?').get(id); if (!p) throw new HttpError(404, 'NOT_FOUND', 'No paper with that number.'); return p; };
  function unwrapFor(paper, beacon) {
    if (now() < paper.release_at) throw new HttpError(425, 'ErrTooEarly', 'The beacon round for this paper is not published yet.', { secondsRemaining: paper.release_at - now(), round: paper.release_round });
    const sig = String(beacon || '').trim().toLowerCase();
    if (!/^[0-9a-f]{96}$/.test(sig) || sig !== C.beaconHex(Buffer.from(get('beacon_secret'), 'hex'), paper.release_round))
      throw new HttpError(422, 'BAD_BEACON', 'That key does not match this paper’s round. It was rejected.');
    return C.unwrapKey(sig, { ct: paper.wrap_ct, iv: paper.wrap_iv, tag: paper.wrap_tag });
  }
  const jobFor = (req) => {
    const j = db.prepare('SELECT * FROM print_jobs WHERE id=?').get(int(req.params.id, 'id', 1, 1e9));
    if (!j) throw new HttpError(404, 'NOT_FOUND', 'No such print job.');
    if (req.user.role === 'officer' && j.centre_id !== req.user.centre_id) throw new HttpError(403, 'FORBIDDEN', 'This job belongs to another centre.');
    return j;
  };
  const jobView = (j) => {
    const c = db.prepare('SELECT status, COUNT(*) n FROM copies WHERE job_id=? GROUP BY status').all(j.id).reduce((a, r) => ({ ...a, [r.status]: r.n }), {});
    const printed = c.printed || 0;
    const distinct = db.prepare("SELECT COUNT(DISTINCT copy_no) n FROM copies WHERE job_id=? AND status='printed'").get(j.id).n;
    const pending = db.prepare("SELECT serial FROM copies WHERE job_id=? AND status='printing'").get(j.id);
    const secs = (j.finished_at || now()) - (j.started_at || now());
    return { id: j.id, paperId: j.paper_id, centreId: j.centre_id, box: boxOf(j.centre_id), printer: j.printer, total: j.total, state: j.state, printed, voided: c.void || 0, inFlight: c.printing || 0, pendingSerial: pending?.serial || null,
      remaining: j.total - printed, duplicates: printed - distinct, sealed: !!j.sealed, keyInMemory: KEYS.has(j.id), startedAt: j.started_at, finishedAt: j.finished_at,
      copiesPerMinute: j.started_at && secs > 0 ? Math.round((printed / secs) * 600) / 10 : null };
  };
  api.post('/print/jobs', auth('admin', 'officer'), (req, res) => {
    const paper = paperRow(int(req.body.paperId, 'paperId', 1, 1e9));
    const centreId = req.user.role === 'officer' ? req.user.centre_id : int(req.body.centreId, 'centreId', 1, 8191);
    if (!db.prepare('SELECT 1 FROM centres WHERE id=? AND active=1').get(centreId)) throw new HttpError(404, 'NOT_FOUND', 'Unknown centre.');
    const printer = int(req.body.printer, 'printer', 1, 8), total = int(req.body.copies, 'copies', 1, 1000);
    const box = boxOf(centreId);
    appendCustody(box, 'box opened', `paper ${paper.id}, printer P${printer}, ${total} copies`);
    let key;
    try { key = unwrapFor(paper, req.body.beacon); }
    catch (e) { appendCustody(box, 'key refused', `${e.code} for paper ${paper.id}`); throw e; }
    const info = db.prepare('INSERT INTO print_jobs(paper_id,centre_id,printer,total,state,created_by,created_at) VALUES(?,?,?,?,?,?,?)').run(paper.id, centreId, printer, total, 'ready', req.user.id, now());
    KEYS.set(Number(info.lastInsertRowid), key);
    appendCustody(box, 'beacon verified', `round ${paper.release_round}, job ${info.lastInsertRowid}`);
    res.status(201).json(jobView(db.prepare('SELECT * FROM print_jobs WHERE id=?').get(info.lastInsertRowid)));
  });
  api.get('/print/jobs', auth('admin', 'officer', 'auditor'), (req, res) => {
    const rows = req.user.role === 'officer'
      ? db.prepare('SELECT * FROM print_jobs WHERE centre_id=? ORDER BY id DESC LIMIT 100').all(req.user.centre_id)
      : db.prepare('SELECT * FROM print_jobs ORDER BY id DESC LIMIT 100').all();
    res.json({ jobs: rows.map(jobView) });
  });
  api.get('/print/jobs/:id', auth('admin', 'officer', 'auditor'), (req, res) => {
    const j = jobFor(req);
    res.json({ ...jobView(j), copies: db.prepare('SELECT copy_no,serial,status,reason,ts FROM copies WHERE job_id=? ORDER BY id DESC LIMIT 60').all(j.id) });
  });
  api.post('/print/jobs/:id/next', auth('admin', 'officer'), (req, res) => {
    const j = jobFor(req);
    if (!['ready', 'printing'].includes(j.state)) throw new HttpError(409, 'WRONG_STATE', `Job is ${j.state}. ${j.state === 'locked' ? 'Enter the key again to resume.' : j.state === 'jammed' ? 'Clear the jam first.' : ''}`.trim());
    const key = KEYS.get(j.id);
    if (!key) { db.prepare("UPDATE print_jobs SET state='locked' WHERE id=?").run(j.id); throw new HttpError(409, 'KEY_NOT_IN_MEMORY', 'The decrypted key is gone from memory. Enter the key again to resume.'); }
    if (db.prepare("SELECT 1 FROM copies WHERE job_id=? AND status='printing'").get(j.id)) throw new HttpError(409, 'COPY_IN_FLIGHT', 'Confirm or void the copy that is printing before starting the next one.');
    const printed = db.prepare("SELECT COUNT(*) n FROM copies WHERE job_id=? AND status='printed'").get(j.id).n;
    if (printed >= j.total) throw new HttpError(409, 'JOB_COMPLETE', 'All copies are printed.');
    const copyNo = printed + 1;
    const attempt = db.prepare('SELECT COUNT(*) n FROM copies WHERE job_id=? AND copy_no=?').get(j.id, copyNo).n + 1;
    const serial = `${pad(j.centre_id, 4)}-P${j.printer}-J${pad(j.id, 4)}-${pad(copyNo, 3)}-A${attempt}`;
    const paper = paperRow(j.paper_id);
    const crypto = require('crypto');
    const d = crypto.createDecipheriv('aes-256-gcm', key, paper.iv); d.setAuthTag(paper.tag);
    const content = Buffer.concat([d.update(paper.ct), d.final()]).toString('utf8');
    const header = `STATE EXAMINATION BOARD (DEMONSTRATION)\n${paper.title} · ${paper.subject}\nCentre ${pad(j.centre_id, 4)} · Printer P${j.printer} · Copy ${pad(copyNo, 3)} of ${j.total}\n${'-'.repeat(48)}\n`;
    const text = C.embedMark(header + content + `\n${'-'.repeat(48)}\nSerial ${serial}`, j.centre_id, j.printer);
    db.prepare('INSERT INTO copies(job_id,copy_no,serial,status,sha,ts) VALUES(?,?,?,?,?,?)').run(j.id, copyNo, serial, 'printing', C.sha256(Buffer.from(text)), now());
    if (j.state === 'ready') db.prepare("UPDATE print_jobs SET state='printing', started_at=? WHERE id=?").run(now(), j.id);
    res.json({ copyNo, serial, text, note: 'Plaintext is returned for printing only. It is not stored; only its hash is.' });
  });
  api.post('/print/jobs/:id/confirm', auth('admin', 'officer'), (req, res) => {
    const j = jobFor(req), serial = str(req.body.serial, 'serial', 60);
    const c = db.prepare("SELECT * FROM copies WHERE job_id=? AND serial=? AND status='printing'").get(j.id, serial);
    if (!c) throw new HttpError(409, 'NOT_IN_FLIGHT', 'That copy is not waiting for confirmation.');
    db.prepare("UPDATE copies SET status='printed', ts=? WHERE id=?").run(now(), c.id);
    const v = jobView(db.prepare('SELECT * FROM print_jobs WHERE id=?').get(j.id));
    if (v.printed >= j.total) {
      db.prepare("UPDATE print_jobs SET state='done', finished_at=? WHERE id=?").run(now(), j.id);
      KEYS.delete(j.id);
      appendCustody(boxOf(j.centre_id), 'copies printed', `job ${j.id}: ${v.printed} printed, ${v.voided} voided`);
    }
    res.json(jobView(db.prepare('SELECT * FROM print_jobs WHERE id=?').get(j.id)));
  });
  api.post('/print/jobs/:id/event', auth('admin', 'officer'), (req, res) => {
    const j = jobFor(req), type = str(req.body.type, 'type', 20);
    if (!['jam', 'clear', 'power_cut'].includes(type)) throw bad('type must be jam, clear or power_cut');
    const box = boxOf(j.centre_id);
    const voidFlight = (reason) => db.prepare("UPDATE copies SET status='void', reason=? WHERE job_id=? AND status='printing'").run(reason, j.id).changes;
    if (type === 'jam') {
      if (!['ready', 'printing'].includes(j.state)) throw new HttpError(409, 'WRONG_STATE', `Job is ${j.state}.`);
      const n = voidFlight('jam'); db.prepare("UPDATE print_jobs SET state='jammed' WHERE id=?").run(j.id);
      appendCustody(box, 'printer jam', `job ${j.id}, ${n} partial copy voided`);
    } else if (type === 'clear') {
      if (j.state !== 'jammed') throw new HttpError(409, 'WRONG_STATE', 'There is no jam to clear.');
      db.prepare("UPDATE print_jobs SET state='printing' WHERE id=?").run(j.id);
      appendCustody(box, 'jam cleared', `job ${j.id}`);
    } else {
      if (['done'].includes(j.state)) throw new HttpError(409, 'WRONG_STATE', 'Job is already complete.');
      const n = voidFlight('power cut'); KEYS.delete(j.id); db.prepare("UPDATE print_jobs SET state='locked' WHERE id=?").run(j.id);
      appendCustody(box, 'power cut', `job ${j.id}, ${n} partial copy voided, key wiped from memory`);
    }
    res.json(jobView(db.prepare('SELECT * FROM print_jobs WHERE id=?').get(j.id)));
  });
  api.post('/print/jobs/:id/resume', auth('admin', 'officer'), (req, res) => {
    const j = jobFor(req);
    if (j.state !== 'locked') throw new HttpError(409, 'WRONG_STATE', 'Only a locked job needs the key again.');
    KEYS.set(j.id, unwrapFor(paperRow(j.paper_id), req.body.beacon));
    const stale = db.prepare("UPDATE copies SET status='void', reason='interrupted' WHERE job_id=? AND status='printing'").run(j.id).changes;
    db.prepare("UPDATE print_jobs SET state=? WHERE id=?").run(j.started_at ? 'printing' : 'ready', j.id);
    appendCustody(boxOf(j.centre_id), 'beacon verified', `job ${j.id} resumed${stale ? `, ${stale} unfinished copy voided` : ''}`);
    res.json(jobView(db.prepare('SELECT * FROM print_jobs WHERE id=?').get(j.id)));
  });
  api.post('/print/jobs/:id/seal', auth('admin', 'officer'), (req, res) => {
    const j = jobFor(req);
    if (j.state !== 'done') throw new HttpError(409, 'WRONG_STATE', 'Finish printing before sealing packets.');
    if (j.sealed) throw new HttpError(409, 'ALREADY', 'Packets are already sealed.');
    db.prepare('UPDATE print_jobs SET sealed=1 WHERE id=?').run(j.id);
    appendCustody(boxOf(j.centre_id), 'packets sealed', `job ${j.id}`);
    res.json(jobView(db.prepare('SELECT * FROM print_jobs WHERE id=?').get(j.id)));
  });

  /* ---------- custody ---------- */
  api.get('/custody', auth('admin', 'auditor', 'officer'), (req, res) => {
    const limit = int(req.query.limit || 100, 'limit', 1, 500);
    let rows;
    if (req.user.role === 'officer') rows = db.prepare('SELECT * FROM custody WHERE box=? ORDER BY seq DESC LIMIT ?').all(boxOf(req.user.centre_id), limit);
    else if (req.query.box) rows = db.prepare('SELECT * FROM custody WHERE box=? ORDER BY seq DESC LIMIT ?').all(str(req.query.box, 'box', 20), limit);
    else rows = db.prepare('SELECT * FROM custody ORDER BY seq DESC LIMIT ?').all(limit);
    const mirror = new Map(db.prepare('SELECT seq,hash FROM custody_mirror').all().map((m) => [m.seq, m.hash]));
    res.json({ entries: rows.map((r) => ({ ...r, mirrored: mirror.has(r.seq), mirrorMatches: mirror.has(r.seq) ? mirror.get(r.seq) === r.hash : null })), mirrorOnline: get('mirror_online') === '1' });
  });
  api.get('/custody/verify', auth('admin', 'auditor'), (req, res) => res.json(verifyChain()));
  api.post('/custody/sync', auth('admin'), (req, res) => { const n = syncMirror(); res.json({ mirrored: n }); });

  /* ---------- leak tracing ---------- */
  api.post('/leaks/trace', auth('admin', 'auditor'), (req, res) => {
    const text = str(req.body.text, 'text', 60000), source = str(req.body.source || 'unspecified', 'source', 120);
    const m = C.readMark(text);
    let result, note, centreId = null, printer = null, serial = null;
    if (!m.found) { result = 'no_mark'; note = 'No invisible mark found. The text may have been retyped, OCR’d or screenshotted, which removes it.'; }
    else if (!m.crcOk) { result = 'refused'; note = 'A mark was found but its checksum failed, so no centre is accused.'; }
    else {
      const centre = db.prepare('SELECT id,name FROM centres WHERE id=?').get(m.centre);
      if (!centre) { result = 'refused'; note = `The checksum passed but centre ${m.centre} is not registered. No centre is accused.`; }
      else {
        centreId = centre.id; printer = m.printer;
        const sm = text.match(/\d{4}-P\d-J\d{4}-\d{3}-A\d+/);
        const copy = sm ? db.prepare('SELECT c.serial, j.centre_id, j.printer FROM copies c JOIN print_jobs j ON j.id=c.job_id WHERE c.serial=?').get(sm[0]) : null;
        if (copy && copy.centre_id === centre.id && copy.printer === printer) { result = 'confirmed'; serial = copy.serial; note = `Mark and serial agree: ${centre.name}, printer P${printer}.`; }
        else if (copy) { result = 'inconsistent'; serial = copy.serial; note = 'The mark and the printed serial point to different centres. Treat as unproven and investigate.'; }
        else { result = 'mark_only'; note = `Mark points to ${centre.name}, printer P${printer}. No matching serial was found in the text.`; }
      }
    }
    const info = db.prepare('INSERT INTO leaks(ts,source,text_len,result,centre_id,printer,serial,note,by_user) VALUES(?,?,?,?,?,?,?,?,?)').run(now(), source, text.length, result, centreId, printer, serial, note, req.user.id);
    if (centreId && ['confirmed', 'mark_only'].includes(result)) appendCustody(boxOf(centreId), 'leak traced', `report ${info.lastInsertRowid}, printer P${printer}`);
    res.status(201).json({ id: info.lastInsertRowid, result, centreId, printer, serial, note, mark: m.found ? { copiesFound: m.runs, agreement: Math.round(m.agreement * 1000) / 10, checksumOk: m.crcOk } : null,
      alert: ['confirmed', 'mark_only'].includes(result) ? `Board alert: ${boxOf(centreId)}, printer P${printer}` : null });
  });
  api.get('/leaks', auth('admin', 'auditor'), (req, res) => res.json({ reports: db.prepare('SELECT * FROM leaks ORDER BY id DESC LIMIT 100').all() }));

  /* ---------- stats ---------- */
  api.get('/stats', auth(), (req, res) => {
    const n = (sql) => db.prepare(sql).get().n;
    const v = ['admin', 'auditor'].includes(req.user.role) ? verifyChain() : null;
    res.json({ papers: n('SELECT COUNT(*) n FROM papers'), lockedPapers: db.prepare('SELECT COUNT(*) n FROM papers WHERE release_at>?').get(now()).n, centres: n('SELECT COUNT(*) n FROM centres WHERE active=1'),
      jobs: n('SELECT COUNT(*) n FROM print_jobs'), copiesPrinted: n("SELECT COUNT(*) n FROM copies WHERE status='printed'"), copiesVoided: n("SELECT COUNT(*) n FROM copies WHERE status='void'"),
      leakReports: n('SELECT COUNT(*) n FROM leaks'), custodyEntries: n('SELECT COUNT(*) n FROM custody'),
      chain: v ? { ok: v.ok, problems: v.problems.length, silentBoxes: v.silentBoxes.length, unmirrored: v.unmirrored } : null });
  });

  /* ---------- admin demo tools (clearly labelled: they attack the log on purpose) ---------- */
  api.post('/admin/demo/tamper', auth('admin'), (req, res) => {
    const seq = int(req.body.seq, 'seq', 1, 1e9), mode = str(req.body.mode, 'mode', 20);
    const r = db.prepare('SELECT * FROM custody WHERE seq=?').get(seq);
    if (!r) throw new HttpError(404, 'NOT_FOUND', 'No such log entry.');
    if (mode === 'edit') db.prepare("UPDATE custody SET detail=detail||' (edited)' WHERE seq=?").run(seq);
    else if (mode === 'delete') db.prepare('DELETE FROM custody WHERE seq=?').run(seq);
    else if (mode === 'rewrite') {
      const rows = db.prepare('SELECT * FROM custody WHERE seq>=? ORDER BY seq').all(seq);
      let prev = seq > 1 ? db.prepare('SELECT hash FROM custody WHERE seq=?').get(seq - 1)?.hash || 'GENESIS' : 'GENESIS';
      rows.forEach((x, i) => { if (i === 0) x.detail += ' (rewritten)'; x.prev_hash = prev; x.hash = chainHash(x); prev = x.hash; db.prepare('UPDATE custody SET detail=?,prev_hash=?,hash=? WHERE seq=?').run(x.detail, x.prev_hash, x.hash, x.seq); });
    } else throw bad('mode must be edit, delete or rewrite');
    res.json({ tampered: seq, mode, verify: verifyChain() });
  });
  api.post('/admin/demo/restore', auth('admin'), (req, res) => {
    const pending = db.prepare('SELECT COUNT(*) n FROM custody WHERE seq NOT IN (SELECT seq FROM custody_mirror)').get().n;
    if (pending) throw new HttpError(409, 'UNMIRRORED_ENTRIES', `${pending} entries are not in the board mirror, so restoring would delete them. Sync pending entries first.`);
    const m = db.prepare('SELECT * FROM custody_mirror ORDER BY seq').all();
    db.transaction(() => { db.prepare('DELETE FROM custody').run(); for (const r of m) db.prepare('INSERT INTO custody(seq,ts,box,event,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)').run(r.seq, r.ts, r.box, r.event, r.detail, r.prev_hash, r.hash); })();
    res.json({ restored: m.length, verify: verifyChain() });
  });
  api.post('/admin/demo/mirror', auth('admin'), (req, res) => { set('mirror_online', req.body.online ? '1' : '0'); res.json({ mirrorOnline: get('mirror_online') === '1' }); });

  app.use('/api', api);
  app.use('/api', (req, res) => { throw new HttpError(404, 'NOT_FOUND', `No API route ${req.method} ${req.path}`); });
  app.use(express.static(path.join(__dirname, '..', 'public'), { extensions: ['html'], maxAge: '5m' }));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err instanceof HttpError) return res.status(err.status).json({ error: err.code, message: err.message, ...(err.extra || {}) });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'BAD_JSON', message: 'The request body is not valid JSON.' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'TOO_LARGE', message: 'The request is too large.' });
    console.error(err);
    res.status(500).json({ error: 'SERVER_ERROR', message: 'Something went wrong on the server.' });
  });
  app.locals.db = db;
  return app;
}
module.exports = { createApp };
