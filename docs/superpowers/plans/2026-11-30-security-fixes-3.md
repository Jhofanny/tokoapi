# Rencana — Perbaikan keamanan TokoAPI review 3 (2026-11-30)

Tujuan: tutup 4 temuan terbuka dari `docs/security-review-2.md` (M-4, M-5, M-6)
dan minor L-12, L-13, L-14, tanpa mengubah endpoint lama yang dipakai user
dan tanpa menyentuh tampilan docs.

Arsitektur: semua state baru di SQLite yang sama (bukan Redis — satu
dependensi lebih sedikit, sesuai ponytail); rate limit login per-email di
DB agar berlaku lintas worker; rotasi refresh token + tabel revocation;
penyapu kedaluwarsa lewat CLI + systemd timer 15 menit; rate limit
in-memory generik untuk register/refresh/webhook.

Stack: Flask + SQLAlchemy + PyJWT, unittest. Spec: laporan review 2 +
elephant-goldfish (H2, H3, H6, L-12–L-14).

Batasan global (disalin dari tugas):
- Endpoint lama tetap jalan (tambah field respons boleh, hapus tidak).
- Jangan sentuh tampilan docs (`templates/docs.html`, `static/docs.css`).
- Jangan isi data demo ke DB live.
- Test-first; semua tes hijau sebelum deploy.

## Tugas

### T1 — Rate limit login per-email di DB (M-4/H6)
File: `tokoapi/models.py` (+ tabel `LoginAttempt`), `tokoapi/routes.py`,
`tests/test_api.py`.
- Model `LoginAttempt`: id, email (index), ip, created_at.
- `_login_allowed`: tetap cek in-memory per (ip, email) ≤ 5/15 mnt,
  tambah cek DB per email ≤ 10 gagal/15 mnt (lintas IP & worker).
- `_login_record_fail`: catat juga ke DB; hapus baris email itu saat
  login berhasil; prune baris kedaluwarsa.
- Tes: `test_login_rate_limit_per_email_blocks_many_ips` — 10 gagal
  dari 10 IP berbeda (header `X-Forwarded-For`) lalu percobaan ke-11
  dari IP baru → 429; login benar setelah itu tetap bisa (reset).

### T2 — Rotasi + revocation refresh token, endpoint logout (M-5/H2)
File: `tokoapi/models.py` (+ tabel `RefreshToken`), `tokoapi/auth.py`,
`tokoapi/routes.py`, `tests/test_api.py`.
- Model `RefreshToken`: jti (unik, index), user_id, revoked_at,
  expires_at, created_at.
- `make_refresh_token` menyimpan jti ke DB; `refresh()` memvalidasi
  jti ada + belum dicabut, lalu mencabut yang lama dan menerbitkan
  access + refresh baru (respons lama + field `refresh_token`).
- Refresh token yang sudah dicabut dipakai lagi → cabut SEMUA refresh
  token user itu (reuse detection) + 401.
- `POST /api/auth/logout` (body `refresh_token`) mencabut token itu.
- Tes: `test_refresh_rotates_old_refresh_rejected`,
  `test_reused_revoked_refresh_revokes_all`,
  `test_logout_revokes_refresh_token`,
  `test_refresh_still_returns_access` (kompatibilitas respons lama).
- Ruling: refresh token lama (sebelum deploy, tanpa baris DB) akan
  ditolak 401 — pengguna cukup login ulang sekali. Biaya diterima:
  tidak ada cara membedakan token lama yang sah dari token curian
  tanpa baris DB.

### T3 — Penyapu kedaluwarsa (M-6/H3)
File: `tokoapi/routes.py` (+ helper `expire_overdue_orders`),
`tokoapi/cli.py` (+ perintah `sweep-expired-orders`), `tests/test_api.py`.
- Helper memakai `_expire_if_needed` per order (CAS + restore stok
  sudah ada); kembalikan jumlah yang disapu.
- CLI: `flask --app wsgi sweep-expired-orders` (juga `db.create_all()`
  agar tabel baru terbentuk di DB live yang sudah ada).
- Deploy: systemd `tokoapi-sweep.service` (oneshot) +
  `tokoapi-sweep.timer` (tiap 15 menit, Persistent=true).
- Tes: `test_sweep_expired_orders_restores_stock` — order kedaluwarsa
  tanpa dibaca, panggil helper, stok kembali + status `kedaluwarsa`;
  `test_sweep_cli_command` via test CLI runner.

### T4 — Minor (L-12, L-13, L-14)
File: `tokoapi/routes.py`, `tests/test_api.py`.
- `GET /api/admin/orders`: `?page=&per_page=` (default 10, maks 50,
  400 bila bukan angka), respons + `pages`, query DB
  offset/limit (bukan muat semua lalu slice).
- Register duplikat: tetap 409, pesan generik "email tidak dapat
  digunakan" (tanpa kata "sudah terdaftar").
- Rate limit generik in-memory `_rate_limited(scope, ip, limit,
  window)`: register 10/jam/IP, refresh 30/15 mnt/IP, webhook
  30/15 mnt/IP → 429. Prune bila > 10000 kunci (pola yang sama
  seperti login).
- Tes: `test_admin_orders_pagination`, `test_register_duplicate_message_generic`,
  `test_register_rate_limit_429`, `test_refresh_rate_limit_429`,
  `test_webhook_rate_limit_429`.

## Verifikasi
- `python -m unittest discover -s tests` hijau penuh (target 58 + ~12 baru).
- Deploy rsync ke /opt/tokoapi + `flask init-db` (buat tabel baru) +
  restart `tokoapi` + enable timer; verifikasi live curl:
  register+login+checkout+pay-simulasi tetap jalan, refresh lama
  ditolak, timer aktif.
- Tulis `docs/security-review-3.md` + perbarui README (batasan) dan
  `docs/skills-used.md`.

## Review focus
1. Race: dua refresh bersamaan dengan token sama — hanya satu yang
   menang (revoke + insert atomik dalam satu transaksi).
2. Logout dengan refresh token yang sudah dicabut — jangan 500.
3. Sweeper vs pay-simulation bersamaan — CAS `_claim_order_status`
   sudah menjaga; sweeper tidak mengembalikan stok 2x.
4. Rate limit register tidak memblokir alur tes/setup admin yang sah.
5. Migrasi DB live: tabel baru terbentuk tanpa menghapus data lama.
