'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite'); // built into Node 22.13+, nothing to compile

// Small adapter so the rest of the code can use prepare().get/all/run and transaction().
// node:sqlite returns BLOBs as Uint8Array; the app wants Buffers.
const fix = (row) => { if (!row) return row; const o = { ...row }; for (const k in o) if (o[k] instanceof Uint8Array) o[k] = Buffer.from(o[k]); return o; };
class Db {
  constructor(file) { this.raw = new DatabaseSync(file); }
  exec(sql) { this.raw.exec(sql); }
  pragma(text) { this.raw.exec('PRAGMA ' + text); }
  prepare(sql) {
    const st = this.raw.prepare(sql);
    return { get: (...a) => fix(st.get(...a)), all: (...a) => st.all(...a).map(fix), run: (...a) => { const r = st.run(...a); return { changes: Number(r.changes), lastInsertRowid: Number(r.lastInsertRowid) }; } };
  }
  transaction(fn) {
    return (...args) => {
      this.raw.exec('BEGIN IMMEDIATE');
      try { const r = fn(...args); this.raw.exec('COMMIT'); return r; } catch (e) { this.raw.exec('ROLLBACK'); throw e; }
    };
  }
}
const C = require('./crypto');
const { hashPassword } = require('./auth');

const DB_PATH = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'portal.db');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS centres (id INTEGER PRIMARY KEY, name TEXT NOT NULL, district TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','officer','auditor')),
  centre_id INTEGER REFERENCES centres(id), salt TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS papers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, subject TEXT NOT NULL,
  release_at INTEGER NOT NULL, release_round INTEGER NOT NULL,
  ct BLOB NOT NULL, iv BLOB NOT NULL, tag BLOB NOT NULL,
  wrap_ct BLOB NOT NULL, wrap_iv BLOB NOT NULL, wrap_tag BLOB NOT NULL,
  ct_sha TEXT NOT NULL, signature TEXT NOT NULL, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS print_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, paper_id INTEGER NOT NULL REFERENCES papers(id),
  centre_id INTEGER NOT NULL REFERENCES centres(id), printer INTEGER NOT NULL, total INTEGER NOT NULL,
  state TEXT NOT NULL, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL,
  started_at INTEGER, finished_at INTEGER, sealed INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS copies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL REFERENCES print_jobs(id),
  copy_no INTEGER NOT NULL, serial TEXT UNIQUE NOT NULL, status TEXT NOT NULL, reason TEXT, sha TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS custody (
  seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, box TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS custody_mirror (
  seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, box TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL, mirrored_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS leaks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, source TEXT NOT NULL, text_len INTEGER NOT NULL,
  result TEXT NOT NULL, centre_id INTEGER, printer INTEGER, serial TEXT, note TEXT NOT NULL, by_user INTEGER NOT NULL);
`;

const CENTRES = [
  [47, 'Demo Examination Centre, Tumakuru', 'Tumakuru'], [12, 'Demo Examination Centre, Mysuru', 'Mysuru'],
  [203, 'Demo Examination Centre, Hubballi', 'Dharwad'], [388, 'Demo Examination Centre, Belagavi', 'Belagavi'],
  [951, 'Demo Examination Centre, Mangaluru', 'Dakshina Kannada'], [1670, 'Demo Examination Centre, Kalaburagi', 'Kalaburagi'],
  [2410, 'Demo Examination Centre, Ballari', 'Ballari'], [4122, 'Demo Examination Centre, Shivamogga', 'Shivamogga'],
];

function open(file = DB_PATH) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new Db(file);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(SCHEMA);
  const get = (k) => db.prepare('SELECT value FROM meta WHERE key=?').get(k)?.value;
  const set = (k, v) => db.prepare('INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)').run(k, v);
  if (!get('beacon_secret')) set('beacon_secret', crypto.randomBytes(32).toString('hex'));
  if (!get('token_secret')) set('token_secret', crypto.randomBytes(32).toString('hex'));
  if (!get('board_pub')) { const kp = C.newKeyPair(); set('board_pub', kp.pub); set('board_priv', kp.priv); }
  if (!get('mirror_online')) set('mirror_online', '1');
  if (!db.prepare('SELECT 1 FROM centres LIMIT 1').get()) {
    const ins = db.prepare('INSERT INTO centres(id,name,district) VALUES(?,?,?)');
    for (const c of CENTRES) ins.run(...c);
    const u = db.prepare('INSERT INTO users(username,name,role,centre_id,salt,hash) VALUES(?,?,?,?,?,?)');
    const add = (un, name, role, centre, pw) => { const h = hashPassword(pw); u.run(un, name, role, centre, h.salt, h.hash); };
    add('board.admin', 'Board Controller (demo)', 'admin', null, 'Board@2026');
    add('auditor.demo', 'Audit Officer (demo)', 'auditor', null, 'Audit@2026');
    for (const [id, , district] of CENTRES) add('officer.' + id, 'Centre Officer ' + String(id).padStart(4, '0') + ' (demo)', 'officer', id, 'Centre@2026');
  }
  return { db, get, set };
}
module.exports = { open, CENTRES, DB_PATH };
