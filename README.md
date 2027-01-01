# Secure Paper Delivery Portal (demonstration)

A full-stack project for **Projects That Get You Hired #20: leak-proof exam paper**.
A government-portal style site backed by a REST API and a SQLite database.

> Demonstration only. It is not an official government website and is not affiliated with any
> examination authority. The board name, centres, people and papers are fictional. Use dummy papers.

## Run it

```bash
npm install
npm start            # http://localhost:3000
npm test             # 55 end-to-end API checks (takes about 20 s)
npm run seed:reset   # delete the database and start fresh
```
Needs Node.js 22.13 or newer (it uses the built-in `node:sqlite`, so there is nothing to compile; Express is the only dependency). Set `PORT` and `DB_PATH` to change the port or database file.

## Demo accounts

| Role | User name | Password |
|---|---|---|
| Board Controller | `board.admin` | `Board@2026` |
| Centre Officer (Tumakuru, centre 47) | `officer.47` | `Centre@2026` |
| Centre Officer (Mysuru, centre 12) | `officer.12` | `Centre@2026` |
| Auditor | `auditor.demo` | `Audit@2026` |

There is one officer account per centre: `officer.<centre number>` (47, 12, 203, 388, 951, 1670, 2410, 4122).
Change all passwords before putting this anywhere other than your own laptop.

## Walk through it (5 minutes)

1. Sign in as `board.admin`, open **Papers**, lock a dummy paper for 20 seconds from now.
2. Open **Print box**, paste any 96-character string, press *Verify key*. It is refused (ErrTooEarly), and the refusal is logged.
3. After 20 seconds press *Fetch from beacon service*, then *Verify key and open job*. Print a copy, simulate a **jam**, then a **power cut**, resume with the key, and *Auto-print all*. The ledger shows no duplicate copies.
4. Open **Leak trace**, press *Use the last printed copy* and trace it. It names the centre and printer.
5. Open **Custody log**, verify the chain, then run the **tamper test**: edit, delete, or recompute every hash. All three are caught. *Restore from mirror* repairs it.

## What is in each folder

```
server.js            starts the server
src/app.js           all REST routes, roles, custody chain, print jobs, leak tracing
src/crypto.js        AES-256-GCM, Ed25519, simulated beacon, copy-mark encode/decode
src/auth.js          scrypt passwords, signed session tokens
src/db.js            SQLite schema and demo seed data
public/              the portal (HTML, CSS, JavaScript; no build step)
test/api.test.js     end-to-end API tests
```

## Database tables

`centres`, `users`, `papers` (ciphertext only), `print_jobs`, `copies` (hashes and serials only),
`custody` (hash chain), `custody_mirror` (the board's copy), `leaks`, `meta` (keys).

## What is real and what is simulated

Real: AES-256-GCM encryption, Ed25519 signatures, scrypt, signed tokens, SHA-256 hash chain with a
board mirror, role-based access, a job ledger that never prints a copy number twice, keys held in
memory only and wiped on completion or power loss, and zero-width-character marks with a CRC-8.

**Simulated: the beacon.** In production the key for a round is a drand BLS threshold signature that
no single party can make early. Here the server derives it from a secret and refuses to release it
before the round, so anyone with access to the database and secret could cheat. To make it real,
replace `beaconHex()` and `lockPaper()` in `src/crypto.js` with calls to
[drand/tlock](https://github.com/drand/tlock) (MIT / Apache-2.0).

Not included: reading marks from phone photos (the ML track in the guide). This build traces copied
text. A mark does not survive retyping, OCR or screenshots, and the portal says so.

Other limits: the board mirror is a second table in the same database, so it demonstrates the
idea but is not a separate server. Entries created while the mirror is offline are mirrored at sync
time, so tampering before a sync is not detectable.

## API

Open **API docs** in the portal for every endpoint, roles and a curl walk-through. Errors share one
shape: `{"error": "CODE", "message": "..."}`. Status codes: 400 invalid, 401 not signed in,
403 wrong role, 404 missing, 409 wrong state, 422 wrong key, 425 too early, 429 too many sign-ins.

## Accessibility and language

Skip link, keyboard use, text size controls, high-contrast mode, reduced-motion support, and an
English / Kannada switch for the navigation, headings and main labels. Long explanatory text is in English.

## Licence

MIT. The reference library drand/tlock is separately licensed.
