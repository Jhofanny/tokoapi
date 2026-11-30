# TokoAPI — Security review (claude-security + trailofbits, 2026-11-30)

Metode: baca seluruh kode produksi (`tokoapi/*.py`, `wsgi.py`,
`.env.example`, deploy plan), sweep 6 kategori trailofbits
(fallback secret, default credential, fail-open, weak crypto,
permissive access, debug leakage), tiap kandidat diverifikasi ke
sink-nya. Bukan klaim "tidak ada flaw" — ini first pass.

## Cakupan
Diperiksa: `tokoapi/__init__.py`, `models.py`, `auth.py`, `routes.py`,
`cli.py`, `wsgi.py`, `.env.example`, `requirements.txt`.
Tidak diperiksa: dependensi pihak ketiga (Flask/PyJWT/Gunicorn
diasumsikan terbaru per pin), VPS/OS (sudah dikeraskan sebelumnya).

## Temuan terkonfirmasi & diperbaiki
1. **MEDIUM — fail-open secret di env non-production** (`__init__.py`):
   kondisi awal hanya menolak secret kosong bila `ENV == production`,
   sehingga `FLASK_ENV=development` di server akan jalan dengan
   string `"test-only-bukan-production"` yang diketahui publik.
   Perbaikan: kondisi diubah — secret wajib bila bukan `TESTING`,
   apa pun env-nya. Diverifikasi: `create_app` dengan
   `ENV=development` tanpa secret kini raise `RuntimeError`
   (diuji langsung), 42 tes tetap hijau.

## Kandidat yang dibantah (bukan temuan)
- `jwt_secret or "test-only-bukan-production"` — hanya tercapai bila
  `TESTING=True` (tes memakai secret eksplisit) setelah perbaikan di
  atas; di non-test, raise lebih dulu. Bukan jalur produksi.
- `secrets.token_urlsafe(32)` di `auth.py:new_secret()` — fungsi
  generator, bukan secret yang di-commit.
- `SECRET_KEY`/`JWT_SECRET_KEY` di `.env.example` — placeholder
  `isi-dengan-...-acak`, bukan nilai nyata; `.env` masuk `.gitignore`,
  tidak ada file `.env` di repo.
- Demo account — tidak ada (sengaja, sesuai trailofbits).
- `app.run(debug=True)` — tidak ada; `wsgi.py` hanya `app.run(...)`
  tanpa debug (default False), Gunicorn yang dipakai di VPS.

## Yang terverifikasi aman
- **Injection**: tanpa SQL mentah; semua query via SQLAlchemy ORM;
  search `q` memakai `ilike` parameter terikat + escape `%`/`_`
  (`_escape_like`); tes injeksi `' OR '1'='1` → 200, total 0.
- **Auth**: Werkzeug `generate/check_password_hash`; JWT HS256
  eksplisit di encode & decode, klaim `type` dipisah access/refresh
  (refresh dengan access token ditolak — ada tes); token kedaluwarsa
  → 401.
- **Webhook**: `hmac.compare_digest`, secret wajib (tanpa env →
  503 fail-secure), secret tidak pernah di-log.
- **Akses**: decorator `admin_required` di semua endpoint admin;
  pesanan hanya bisa dibaca/dibayar pemiliknya atau admin (tes 403);
  keranjang terisolasi per user (tes).
- **Rate limit**: login 5 gagal / 15 menit per (IP, email) → 429
  (tes).
- **Validasi**: email regex, password min 8, harga int > 0, stok
  int >= 0, qty int >= 1, `bool` ditolak eksplisit (di Python
  `True == 1`); body non-JSON → 400.
- **Header**: nosniff, frame deny, referrer no-referrer, CSP
  `default-src 'self'`; `ProxyFix` seperti KasirKu.
- **Atomic**: checkout validasi-semua-dulu lalu ubah dalam satu
  commit + rollback di `except`; restore stok dalam transaksi yang
  sama dengan perubahan status.

## Batasan / risiko sisa (dicatat, bukan temuan)
- Refresh token tanpa blacklist (7 hari) — dicatat di README.
- Kedaluwarsa malas (lazy) tanpa cron — dicatat di README.
- Race stok paralel di SQLite — dicatat di README.
- Rate limit in-memory: reset bila Gunicorn restart; 2 worker =
  2 ember terpisah (limit efektif 2x) — diterima untuk preview.
