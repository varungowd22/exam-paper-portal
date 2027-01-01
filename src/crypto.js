'use strict';
const crypto = require('crypto');

// Simulated beacon network (stands in for drand quicknet: one round every 3 s).
const GENESIS = 1700000000;
const PERIOD = 3;
const roundAt = (t) => Math.floor((t - GENESIS) / PERIOD) + 1;
const timeOf = (r) => GENESIS + (r - 1) * PERIOD;

const hm = (secret, msg) => crypto.createHmac('sha256', secret).update(msg).digest();
// 48 bytes = 96 hex characters, the same size as a drand BLS signature.
const beaconBytes = (secret, r) => Buffer.concat([hm(secret, 'a' + r), hm(secret, 'b' + r).subarray(0, 16)]);
const beaconHex = (secret, r) => beaconBytes(secret, r).toString('hex');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

function sealAes(key, plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return { ct, iv, tag: c.getAuthTag() };
}
function openAes(key, { ct, iv, tag }) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

// Lock a paper: random data key encrypts the paper; the data key is wrapped with a key
// derived from the beacon value of the release round.
function lockPaper(secret, round, plaintext) {
  const dataKey = crypto.randomBytes(32);
  const body = sealAes(dataKey, Buffer.from(plaintext, 'utf8'));
  const wrapKey = crypto.createHash('sha256').update(beaconBytes(secret, round)).digest();
  const wrap = sealAes(wrapKey, dataKey);
  return { body, wrap };
}
function unwrapKey(beaconHexValue, wrapRow) {
  const wrapKey = crypto.createHash('sha256').update(Buffer.from(beaconHexValue, 'hex')).digest();
  return openAes(wrapKey, wrapRow);
}

// ---- Invisible per-copy mark: 13-bit centre, 3-bit printer, 8-bit CRC, as zero-width characters.
const ZW0 = '\u200B', ZW1 = '\u200C', START = '\u2060';
function crc8(bytes) {
  let c = 0;
  for (const b of bytes) { c ^= b; for (let i = 0; i < 8; i++) c = (c & 0x80) ? (((c << 1) ^ 0x07) & 255) : ((c << 1) & 255); }
  return c;
}
function markWord(centre, printer) {
  const v = ((centre & 0x1fff) << 3) | (printer & 7);
  return (v << 8) | crc8([(v >> 8) & 255, v & 255]);
}
function markString(centre, printer) {
  const w = markWord(centre, printer);
  let s = START;
  for (let j = 23; j >= 0; j--) s += ((w >> j) & 1) ? ZW1 : ZW0;
  return s;
}
// Put the mark after the first word of every non-empty line, so partial copies still carry it.
function embedMark(text, centre, printer) {
  const m = markString(centre, printer);
  return text.split('\n').map((line) => {
    if (!line.trim()) return line;
    const i = line.indexOf(' ');
    return i === -1 ? line + m : line.slice(0, i) + m + line.slice(i);
  }).join('\n');
}
function readMark(text) {
  const runs = [...text.matchAll(/\u2060([\u200B\u200C]{24})/g)].map((m) => m[1]);
  if (!runs.length) return { found: false, runs: 0 };
  const bits = [];
  let agree = 0;
  for (let j = 0; j < 24; j++) {
    const ones = runs.filter((r) => r[j] === ZW1).length;
    const bit = ones * 2 > runs.length ? 1 : 0;
    bits.push(bit);
    agree += Math.max(ones, runs.length - ones);
  }
  const w = bits.reduce((a, b) => (a << 1) | b, 0);
  const v = w >>> 8, c = w & 255;
  const crcOk = crc8([(v >> 8) & 255, v & 255]) === c;
  return { found: true, runs: runs.length, crcOk, centre: v >> 3, printer: v & 7, agreement: agree / (24 * runs.length) };
}

function newKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { pub: publicKey.export({ type: 'spki', format: 'pem' }), priv: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}
const signMsg = (privPem, msg) => crypto.sign(null, Buffer.from(msg), crypto.createPrivateKey(privPem)).toString('hex');
const verifyMsg = (pubPem, msg, sigHex) => {
  try { return crypto.verify(null, Buffer.from(msg), crypto.createPublicKey(pubPem), Buffer.from(sigHex, 'hex')); } catch { return false; }
};

module.exports = { GENESIS, PERIOD, roundAt, timeOf, beaconHex, beaconBytes, sha256, lockPaper, unwrapKey, embedMark, readMark, markString, newKeyPair, signMsg, verifyMsg, crc8 };
