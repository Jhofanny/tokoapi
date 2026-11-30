# TokoAPI — Security review 3 (2026-11-30)

Menutup 4 temuan terbuka dari `docs/security-review-2.md` (M-4, M-5, M-6)
dan minor L-12, L-13, L-14, sesuai rencana
`docs/superpowers/plans/2026-11-30-security-fixes-3.md` (test-first,
73 tes hijau, dari 58).

## Yang diperbaiki

### M-4 — Rate limit login per-email di DB (lintas IP & worker)
- Tabel baru `login_attempts` (email, ip, created_at). Setiap login
  gagal dicatat; login berhasil menghapus jejak email itu.
- `_login_allowed` kini dua lapis: in-memory per (IP, email) ≤ 5/15
  mnt (tetap) + DB per email ≤ 10 gagal/15 mnt (baru, berlaku lintas
  worker dan restart).
- Lockout: selama jendela 15 menit, login benar pun ditolak (429) —
  kalau password benar bisa menerobos, batasnya tidak ada gunanya.
  Ambang 10 (bukan 5) dipilih agar satu penyerang tidak mudah
  mengunci akun korban (lockout DoS).
- Verifikasi: `test_login_rate_limit_per_email_blocks_many_ips`
  (10 gagal dari 10 IP berbeda → percobaan ke-11 dari IP baru = 429)
  dan `test_login_success_resets_per_email_limit` (lockout lalu
  pulih setelah jendela lewat).

### M-5 — Rotasi + revocation refresh token, endpoint logout
- Tabel baru `refresh_tokens` (jti unik, user_id, revoked_at,
  expires_at). `make_refresh_token` menyimpan jti saat login/refresh.
- `POST /api/auth/refresh` kini: validasi jti ada di DB + belum
  dicabut → cabut token lama secara atomik (claim `WHERE revoked_at
  IS NULL`) → terbitkan access + refresh baru (respons lama + field
  `refresh_token` — kompatibel mundur).
- Reuse detection: token yang sudah dicabut dipakai lagi → cabut
  SEMUA refresh token user itu + 401.
- `POST /api/auth/logout` (body `refresh_token`) mencabut token itu;
  idempotent (sudah dicabut tetap 200).
- **Perubahan perilaku yang perlu diketahui:** refresh token yang
  diterbitkan sebelum deploy ini (tanpa baris DB) ditolak 401 —
  pengguna cukup login ulang sekali. Tidak ada cara membedakan token
  lama yang sah dari token curian tanpa baris DB.
- Verifikasi: `test_refresh_rotates_old_refresh_rejected`,
  `test_reused_revoked_refresh_revokes_all`,
  `test_logout_revokes_refresh_token`, `test_refresh_unknown_token_rejected`.

### M-6 — Penyapu kedaluwarsa (systemd timer)
- Helper `expire_overdue_orders()` di `routes.py`: memakai
  `_expire_if_needed` yang sudah ada (CAS + restore stok atomik),
  jadi sweeper tidak bisa mengembalikan stok 2x meski balapan dengan
  pay-simulation. Sekalian membersihkan refresh token dan percobaan
  login yang sudah kedaluwarsa.
- CLI `flask --app wsgi sweep-expired-orders` (juga `db.create_all()`
  agar tabel baru terbentuk di DB live yang sudah ada).
- Deploy: systemd `tokoapi-sweep.service` (oneshot) +
  `tokoapi-sweep.timer` (tiap 15 menit, `Persistent=true`).
  Kedaluwarsa malas saat order dibaca tetap dipertahankan (lapis 2).
- Verifikasi: `test_sweep_expired_orders_restores_stock`,
  `test_sweep_cli_command`, `test_sweep_skips_unexpired_orders`.

### L-12 — Pagination admin orders
- `GET /api/admin/orders` kini `?page=&per_page=` (default 10, maks
  50, 400 bila bukan angka), query DB offset/limit (sebelumnya muat
  semua order lalu kembalikan tanpa batas), respons + `pages`.
- Verifikasi: `test_admin_orders_pagination`.

### L-13 — Register tidak membocorkan email
- Duplikat tetap 409, pesan diganti "email tidak dapat digunakan"
  (tanpa kata "sudah terdaftar").
- Verifikasi: `test_register_duplicate_message_generic`.

### L-14 — Rate limit register / refresh / webhook
- Helper generik `_rate_limited(scope, ip, limit, window)` in-memory
  (prune > 10000 kunci, pola yang sama seperti login): register
  10/jam/IP, refresh 30/15 mnt/IP, webhook 30/15 mnt/IP → 429.
  Webhook dicek sebelum secret diperiksa.
- Verifikasi: `test_register_rate_limit_429`,
  `test_refresh_rate_limit_429`, `test_webhook_rate_limit_429`.

## Verifikasi akhir
- Suite lokal: 73/73 hijau, 2x jalan (cek flaky, termasuk tes race).
- Deploy: rsync ke /opt/tokoapi + `sweep-expired-orders` sekali
  (membuat tabel `refresh_tokens`, `login_attempts`) + restart
  `tokoapi` + timer aktif.
- Live: register + login + checkout + pay-simulasi tetap jalan;
  refresh lama ditolak 401 setelah rotasi; timer `active`.

## Yang sengaja tidak diubah
- Endpoint lama tetap jalan (hanya tambah field `refresh_token` di
  respons refresh dan `pages` di admin orders).
- `templates/docs.html` / `static/docs.css` tidak disentuh — halaman
  docs belum mencantumkan `POST /api/auth/logout` (perlu pemolesan
  konten terpisah bila mau).
- Tidak ada data demo yang dimasukkan ke DB live.
