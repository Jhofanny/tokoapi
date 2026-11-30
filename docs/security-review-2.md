# TokoAPI — Security review 2 (claude-security + trailofbits, 2026-11-30)

Review lanjutan dari `docs/security-review.md` (review 1). Metode sama:
baca seluruh kode produksi, sweep 6 kategori trailofbits-insecure-defaults
(fallback secret, default credential, fail-open, weak crypto, permissive
access, debug leakage), tiap kandidat diverifikasi ke sink-nya dengan
skrip reproduksi lokal (`/tmp/verify_tokoapi.py`) dan probe live
read-only ke `https://tokoapi.meyzel.my.id/`. Bukan klaim "tidak ada
flaw" — ini first pass kedua.

Perubahan dibanding review 1: temuan review 1 yang sudah diperbaiki
(fail-open secret) tetap diperbaiki; review ini menemukan 1 celah
fail-open lanjutan (secret pendek diterima), 3 race condition stok,
1 bug integritas (produk dihapus → keranjang 500), 1 timing oracle,
dan beberapa 500 dari input tak tervalidasi. Semua yang jelas-jelas
aman sudah diperbaiki langsung di `~/workspace/tokoapi/` + tes
(58 tes hijau, dari 42). Yang butuh keputusan user hanya dilaporkan.

## Ringkasan

| Severity | Jumlah | Diperbaiki | Butuh keputusan user |
|---|---|---|---|
| CRITICAL | 0 | — | — |
| HIGH | 0 | — | — |
| MEDIUM | 6 | 3 | 3 |
| LOW | 11 | 8 | 3 |
| Info / by design | 4 | — | — |

## Cakupan

Diperiksa: `tokoapi/__init__.py`, `models.py`, `auth.py`, `routes.py`,
`cli.py`, `wsgi.py`, `.env.example`, `requirements.txt`,
`tests/test_api.py`, `templates/docs.html` (baca saja, tidak diubah),
`static/docs.css` (tidak disentuh), respons HTTP live
(header, redirect HTTP→HTTPS, keterjangkauan port 8002, probe
rate-limit login), dan CVE dependensi via OSV API.

Tidak diperiksa (alasan):
- **Konfigurasi deploy VPS `/opt/tokoapi`, Nginx, systemd, `.env`
  live, jumlah worker Gunicorn** — SSH `root@209.97.169.72` dari VM
  ini ditolak (`Permission denied (publickey,password)`); kunci SSH
  sesi ini tidak terotorisasi di VPS. Tidak ada perubahan di VPS.
  Akibatnya: penyebab pasti perilaku rate-limit live (lihat M-4)
  dan isi `.env` live belum bisa dipastikan; butuh pengecekan dari
  sesi yang kuncinya terotorisasi / oleh user.
- **Isi database live** — tidak dibaca; probe live hanya memakai
  email palsu (`tidakada@toko.local`, `probe2@toko.local`) dan
  login gagal, tanpa akun sungguhan.
- **File `docs.html` / `docs.css`** — tidak diubah (agen lain
  memolesnya); hanya dibaca untuk audit XSS/CSP.

## Temuan MEDIUM

### M-1 — Race condition checkout: oversell stok terakhir (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `checkout()` (dulu `prod.stock -=
  item.qty` setelah cek di Python).
- **Bukti:** cek-lalu-kurangi tanpa kunci baris. Dua checkout
  bersamaan untuk stok 1: keduanya membaca `stock == 1`, lolos
  validasi, keduanya menulis `stock = 0` → 2 pesanan untuk 1 barang
  (oversell). Pola yang sama seperti temuan StockFlow dulu, tapi di
  sini belum ada penjaga atomik. README sudah mencatat "tidak
  dijamin urutannya oleh DB" — review ini membuktikan jalurnya dan
  menutupnya.
- **Dampak:** pelanggan kedua membayar barang yang tidak ada;
  stok akhir 0 tapi 2 pesanan aktif. Untuk API simulasi/preview
  dampak bisnis kecil; untuk toko produksi dengan uang sungguhan
  ini HIGH.
- **Perbaikan:** pengurangan stok kini `UPDATE products SET stock =
  stock - :qty WHERE id = :id AND stock >= :qty` (SQLAlchemy
  Core `update()`), `rowcount == 0` → rollback + 400 "stok tidak
  mencukupi". Cek awal tetap ada sebagai jalan pintas; penjaga
  sebenarnya adalah klausa `WHERE`.
- **Verifikasi:** tes thread `test_concurrent_checkout_last_item_no_oversell`
  (2 thread, 1 stok, barrier) → hasil `[201, 400]`, stok akhir 0,
  tepat 1 pesanan. Suite 2x jalan tanpa flaky.

### M-2 — Race double-restore stok: kedaluwarsa / bayar-gagal / batal bersamaan (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `_expire_if_needed()`,
  `_apply_payment_result()`, `admin_update_order()` (transisi
  `dibatalkan`).
- **Bukti:** ketiganya membaca `status == "menunggu_bayar"`,
  lalu mengembalikan stok dan mengubah status dalam dua langkah
  terpisah. Dua request bersamaan (mis. dua `pay-simulation`
  `gagal`, atau admin batal vs kedaluwarsa malas) sama-sama lolos
  cek lalu sama-sama `_restore_stock()` → stok bertambah 2x.
- **Dampak:** stok mengembang (phantom stock) — barang terjual
  lebih dari yang ada.
- **Perbaikan:** helper baru `_claim_order_status()` —
  compare-and-swap `UPDATE orders SET status = :baru WHERE id = :id
  AND status = :lama`; hanya satu request mendapat `rowcount == 1`.
  Klaim gagal → pemanggil menjawab 409 ("pesanan sudah diproses" /
  "pesanan sudah berubah, muat ulang"), stok tidak dikembalikan.
  `_expire_if_needed` me-refresh order bila klaim gagal.
- **Verifikasi:** `test_claim_order_status_cas` (klaim kedua
  gagal) dan `test_pay_failed_twice_restores_stock_once` (gagal
  ke-2 → 409, stok tetap 10). Tes lama `test_pay_twice_409` dan
  `test_expired_order_pay_restores_stock` tetap hijau.
- **Catatan:** perbaikan ini juga memperbaiki detail audit yang
  ikut terlihat: `_audit(... f"{order.status} -> {new_status}")`
  dipanggil setelah `order.status` diganti, jadi detail lama
  tertulis "dikirim -> dikirim". Kini memakai `old_status` yang
  disimpan sebelum klaim.

### M-3 — Secret pendek diterima saat start (DIPERBAIKI)
- **Lokasi:** `tokoapi/__init__.py` — `create_app()`.
- **Bukti:** setelah perbaikan review 1, kode hanya menolak secret
  **kosong**. Verifikasi lokal: `create_app({"TESTING": False,
  "JWT_SECRET_KEY": "abc", "SECRET_KEY": "xyz"})` jalan tanpa
  raise. Secret HS256 pendek bisa di-brute-force offline bila
  bocor (JWT bisa dipalsukan dengan secret yang ditebak).
- **Dampak:** bila `.env` live terisi secret pendek/lemah (tidak
  bisa dicek — SSH ditolak), token bisa ditempa.
- **Perbaikan:** non-testing kini raise `RuntimeError` bila
  `JWT_SECRET_KEY` / `SECRET_KEY` < 32 karakter (sesuai
  `.env.example`: "32-karakter-acak-minimal").
- **Verifikasi:** `test_short_secret_raises_in_production`
  (pendek → raise; 32 karakter → jalan).
- **⚠️ PENTING SEBELUM DEPLOY:** pastikan secret di `.env` VPS
  memang ≥ 32 karakter; bila lebih pendek, aplikasi tidak akan
  start setelah deploy perbaikan ini. Cek dulu isi `.env` live
  (panjangnya saja, jangan kirim nilainya ke chat).

### M-4 — Rate limit login per (IP, email), in-memory, per-worker — efektivitas live belum terbukti (BUTUH KEPUTUSAN USER)
- **Lokasi:** `tokoapi/routes.py` — `_login_allowed()` /
  `_login_record_fail()`, `app.login_attempts` (dict in-memory).
- **Bukti live:** 39x login gagal beruntun ke
  `https://tokoapi.meyzel.my.id/api/auth/login` (email
  `probe2@toko.local`, 2026-11-30 ~15:42–15:44 WIB) — **nol
  respons 429**, semua 401. Secara lokal, tes
  `test_login_rate_limit_429_after_5_failures` hijau, jadi logika
  kodenya benar.
- **Kenapa belum bisa disimpulkan rusak:** (1) IP egress VM ini
  berputar tiap koneksi (terbukti: `ifconfig.me` memberi IPv6
  berbeda tiap request, IPv4 `104.29.197.209` lalu
  `104.29.200.165`) — tiap percobaan kemungkinan masuk ember
  `(ip, email)` yang berbeda, jadi 429 memang tidak akan muncul
  dari jaringan ini; (2) 2 worker Gunicorn = 2 ember terpisah
  (sudah dicatat di review 1); (3) versi kode live / nilai env
  `RATE_LIMIT_LOGIN` belum bisa dicek (SSH ditolak).
- **Dampak (desain):** penyerang dengan IP berputar (botnet,
  Tor, cloud IP pool) mendapat 5 percobaan per IP per email —
  praktis tanpa batas untuk satu akun. Ini kelas yang sama dengan
  temuan HIGH pentest StockFlow (bypass via X-Forwarded-For);
  di sini spoofing XFF tidak terbukti lolos (Nginx kemungkinan
  meng-append IP asli; tidak bisa verifikasi config), tapi rotasi
  IP biasa sudah cukup.
- **Belum diubah (butuh keputusan):** opsi: (a) tambah batas
  per-email lintas IP (mis. 20 gagal / 15 menit per email) —
  trade-off: penyerang bisa mengunci akun korban (lockout DoS);
  (b) simpan rate limit di store bersama (Redis/SQLite) agar
  berlaku lintas worker + restart; (c) terima apa adanya untuk
  preview. Rekomendasi: (a) dengan ambang longgar + (b) bila
  TokoAPI naik ke live resmi.

### M-5 — Refresh token tanpa blacklist / rotasi, berlaku 7 hari (BUTUH KEPUTUSAN USER — sudah dicatat di README)
- **Lokasi:** `tokoapi/auth.py` — `REFRESH_DAYS = 7`,
  `make_refresh_token()`; tidak ada tabel blacklist/revocation.
- **Bukti:** `current_user_from_token(token, "refresh")` hanya
  memeriksa signature + `type` + `exp`. Token refresh yang dicuri
  (mis. dari log, XSS di client lain, atau perangkat hilang)
  bisa dipakai berulang kali selama 7 hari untuk mencetak access
  token baru — tidak ada cara mencabutnya kecuali ganti
  `JWT_SECRET_KEY` (yang sekaligus mematikan semua sesi).
- **Dampak:** pencurian satu refresh token = akses akun 7 hari.
  Access token pendek (15 menit) membatasi dampak per token,
  tapi refresh-lah yang dicuri.
- **Belum diubah (butuh keputusan):** rotasi refresh token
  (tiap refresh mengeluarkan refresh baru + reuse detection) atau
  blacklist di DB. Keduanya mengubah perilaku API dan butuh
  migrasi — diputuskan user. Untuk preview, risiko diterima dan
  sudah didokumentasikan di README.

### M-6 — Kedaluwarsa order malas tanpa cron/scheduler (BUTUH KEPUTUSAN USER — sudah dicatat di README)
- **Lokasi:** `tokoapi/routes.py` — `_expire_if_needed()` hanya
  dipanggil saat order dibaca/dibayar/dilist.
- **Bukti:** order `menunggu_bayar` yang tidak pernah disentuh
  setelah 30 menit tetap mengunci stok sampai ada yang membacanya.
  Stok bisa terkunci berjam-jam bila tidak ada traffic ke order itu.
- **Dampak:** stok tertahan; di preview kecil, di toko ramai bisa
  berarti barang "habis" padahal pembelinya sudah pergi.
- **Belum diubah (butuh keputusan):** cron/APScheduler yang
  menjalankan `_expire_if_needed` berkala, atau ganti ke
  `ORDER_EXPIRY` job. Perilaku + deploy berubah — diputuskan user.

## Temuan LOW

### L-1 — HSTS tidak ada di respons live (DIPERBAIKI)
- **Bukti live:** `curl -sI https://tokoapi.meyzel.my.id/` —
  ada `CSP`, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer`, **tanpa
  `Strict-Transport-Security`**. HTTP→HTTPS sudah 301
  (`curl -I http://tokoapi.meyzel.my.id/api/health` → 301 ke
  https), jadi downgrade attack pertama kali masih mungkin
  (SSL stripping pada kunjungan pertama).
- **Perbaikan:** `_security_headers` di `__init__.py` kini
  mengirim `Strict-Transport-Security: max-age=31536000;
  includeSubDomains` **hanya bila `request.is_secure`** (di
  belakang Nginx, `ProxyFix` meneruskan `X-Forwarded-Proto`).
  `includeSubDomains` aman: semua subdomain `meyzel.my.id`
  sudah HTTPS + sertifikat valid.
- **Verifikasi:** `test_hsts_present_on_https_absent_on_http`
  (HTTPS → ada; HTTP → tidak ada, sesuai perilaku browser yang
  mengabaikan HSTS lewat HTTP).

### L-2 — CSP kurang direktif hardening (DIPERBAIKI)
- **Lokasi:** `tokoapi/__init__.py` — CSP lama hanya
  `default-src 'self'; style-src 'self'; img-src 'self' data:`.
- **Perbaikan:** tambah `object-src 'none'; base-uri 'self';
  frame-ancestors 'none'; form-action 'self'`. Halaman docs
  tidak memakai plugin/form/inline script (dicek isi
  `docs.html`), jadi tidak ada yang rusak.
- **Verifikasi:** `test_csp_hardened`.

### L-3 — Hapus produk merusak keranjang user: CartItem yatim → 500 (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `delete_product()` +
  `_cart_view()` + `checkout()`.
- **Bukti (lokal):** produk masuk keranjang → admin hapus produk
  → `GET /api/cart` 500, `POST /api/cart` 500 (item sempat
  ter-commit dulu), `POST /api/checkout` 500
  (`AttributeError: 'NoneType' object has no attribute 'price'`).
  Penyebab: SQLite FK tidak ditegakkan (tanpa
  `PRAGMA foreign_keys=ON`), jadi `DELETE` produk sukses dan
  meninggalkan `CartItem` tanpa `Product`.
- **Dampak:** satu aksi admin yang sah membuat semua user yang
  punya produk itu di keranjang tidak bisa belanja (500 di semua
  endpoint keranjang/checkout) sampai mereka... bahkan tidak bisa
  menghapus itemnya — `DELETE /api/cart/<id>` juga memanggil
  `_cart_view` yang 500.
- **Perbaikan:** `delete_product` kini menghapus `CartItem`
  terkait dulu; `_cart_view` melewati item yatim (pertahanan
  lapis kedua untuk data lama); `checkout` menolak 400 bila ada
  item yatim. Pesanan lama aman: `OrderItem` menyimpan snapshot
  nama + harga.
- **Verifikasi:** `test_delete_product_in_cart_keeps_cart_working`
  (cart 200 kosong, checkout 400 "keranjang kosong").

### L-4 — Login timing oracle: keberadaan email bisa ditebak (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `login()`.
- **Bukti (lokal):** 5x login email terdaftar (password salah):
  **0,130 detik/percobaan**; 5x email tidak ada: **0,001
  detik/percobaan** — beda 130x karena `check_password_hash`
  hanya jalan bila user ada. Responsnya sama-sama 401, tapi
  timing membocorkan email terdaftar.
- **Perbaikan:** helper baru `verify_login_password()` di
  `auth.py` — bila user `None`, jalankan `check_password_hash`
  terhadap hash dummy (`_DUMMY_HASH`, dibuat sekali di import
  dari `secrets.token_urlsafe(32)`).
- **Verifikasi:** skrip verifikasi ulang — keduanya **0,132
  detik/percobaan**.

### L-5 — Body JSON non-dict → 500 di semua endpoint (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `_json()`.
- **Bukti (lokal):** `POST /api/auth/register` body `[1,2,3]`
  atau `"hello"` → 500 (`AttributeError: 'list' object has no
  attribute 'get'`). Sama untuk semua endpoint yang memakai
  `_json()`.
- **Perbaikan:** `_json()` mengembalikan `{}` untuk JSON
  non-dict; validasi field kemudian menjawab 400 yang benar.
  Body bukan JSON / gagal parse tetap `None` → 400 "body harus
  JSON".
- **Verifikasi:** `test_register_json_array_body_400_not_500`,
  `test_register_json_string_body_400_not_500`.

### L-6 — `GET /api/orders?page=abc` → 500 (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `my_orders()`.
- **Bukti (lokal):** `?page=abc` / `?per_page=xyz` → 500
  (`ValueError` tak tertangkap). `list_products` sudah benar
  (try/except → 400); `my_orders` ketinggalan.
- **Perbaikan:** bungkus `try/except (TypeError, ValueError)` →
  400 "page/per_page harus angka".
- **Verifikasi:** `test_my_orders_bad_page_400_not_500`.

### L-7 — Webhook `order_id` non-int → 500 (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `webhook_payment()`.
- **Bukti (lokal):** `{"order_id": {"a": 1}}` → 500
  (`session.get` dengan dict); `{"order_id": "abc"}` → 404
  (aman). `add_cart` dengan `product_id` aneh sudah aman (404).
- **Perbaikan:** validasi `isinstance(order_id, int)` (tolak
  `bool`) sebelum `_order_or_404` → 400 "order_id harus angka".
- **Verifikasi:** `test_webhook_order_id_dict_400_not_500`,
  `test_webhook_order_id_string_400_not_500`.

### L-8 — `price`/`stock` raksasa → 500 saat commit (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `_validate_product()`.
- **Bukti (lokal):** `POST /api/products` dengan
  `price = 10**30` (admin) → 500 (SQLite INTEGER overflow,
  `OverflowError` saat commit). Validasi lama hanya memeriksa
  `> 0`.
- **Perbaikan:** tolak `price`/`stock` > `2**63 - 1` (batas
  kolom INTEGER SQLite) → 400 "price/stock terlalu besar".
- **Verifikasi:** `test_create_product_huge_price_400_not_500`.
- **Sisa:** `total` pesanan (`price × qty`) masih bisa overflow
  bila admin membuat produk dengan harga dan stok sama-sama
  mendekati batas — butuh admin yang sah, risiko diterima,
  dicatat di sini.

### L-9 — Password tanpa panjang maksimum (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `register()` (dan
  `tokoapi/cli.py` — `seed-admin`).
- **Bukti (lokal):** register password 5000 karakter → 201.
  Hashing scrypt password raksasa membebani CPU; `register`
  tidak di-rate-limit, jadi ini jalur DoS CPU murah.
- **Perbaikan:** tolak password > 128 karakter (register dan
  `seed-admin`); 128 karakter tetap diterima.
- **Verifikasi:** `test_register_password_too_long_400`,
  `test_register_password_128_ok`.

### L-10 — Dict rate-limit tumbuh tanpa batas (DIPERBAIKI)
- **Lokasi:** `tokoapi/routes.py` — `_login_allowed()`.
- **Bukti (kode):** kunci `(ip, email)` hanya dibersihkan bila
  kunci itu sendiri dicek lagi; penyerang yang membanjiri
  email/IP berbeda menumbuhkan dict selamanya (memory growth,
  DoS lambat).
- **Perbaikan:** bila dict > 10.000 kunci, buang entri
  kedaluwarsa sampai ≤ 10.000.
- **Verifikasi:** `test_login_attempts_dict_pruned_when_huge`.

### L-11 — PyJWT 2.10.1 punya advisory keamanan (DIPERBAIKI — upgrade)
- **Bukti:** query OSV API untuk `PyJWT 2.10.1` mengembalikan 32
  advisory (di antaranya `crit` header tak tervalidasi
  GHSA-752w-5fwx-jx9f, fixed 2.12.0; ReDoS `is_pem_format`
  GHSA-jwrc-g2q2-pq5p, fixed 2.14.0; sejumlah advisory
  PyJWKClient/SSRF). **Tidak satu pun yang langsung bisa
  dieksploitasi di sini**: aplikasi hanya memakai
  `jwt.encode`/`jwt.decode` HS256 dengan secret string — tanpa
  PyJWKClient, tanpa JWK, tanpa revocation berbasis hash token,
  tanpa `b64=false`. Dinilai LOW, bukan HIGH.
- **Perbaikan:** pin naik ke `PyJWT==2.15.1` (terbaru saat
  review, 2026-11-30) di `requirements.txt` + terpasang di venv;
  58 tes hijau.
- **Dependensi lain bersih (OSV, 2026-11-30):** Flask 3.1.3,
  Flask-SQLAlchemy 3.1.1, Gunicorn 25.3.0, Werkzeug 3.1.9,
  SQLAlchemy 2.1.9, Jinja2 3.1.6, click 8.5.1, itsdangerous
  2.2.0, MarkupSafe 3.0.4 — 0 advisory.

### L-12 — `GET /api/admin/orders` tanpa pagination (BUTUH KEPUTUSAN USER)
- **Lokasi:** `tokoapi/routes.py` — `admin_orders()`.
- **Bukti (kode):** mengembalikan **semua** pesanan tanpa
  `limit`/pagination (bandingkan `list_products` yang dibatasi
  50/halaman). Hanya admin yang bisa mengakses, jadi dampak
  terbatas: respons raksasa + beban DB bila pesanan sudah ribuan.
- **Belum diubah:** menambah pagination mengubah bentuk respons
  admin — diputuskan user (tambah `?page=&per_page=` seperti
  endpoint lain, atau `limit=100`).

### L-13 — Registrasi membocorkan keberadaan email (409) (BUTUH KEPUTUSAN USER)
- **Lokasi:** `tokoapi/routes.py` — `register()`.
- **Bukti:** email sudah terdaftar → 409 "email sudah
  terdaftar"; belum → 201. Penyerang bisa enumerasi email
  pengguna (timing oracle L-4 sudah ditutup, yang ini jalurnya
  respons).
- **Belum diubah:** menutupnya berarti mengubah UX register
  (mis. selalu 201 + kirim email verifikasi) — diputuskan user.
  Umumnya diterima untuk API seperti ini; dicatat saja.

### L-14 — Tanpa rate limit di register / refresh / webhook (BUTUH KEPUTUSAN USER)
- **Lokasi:** `tokoapi/routes.py` — `register()`, `refresh()`,
  `webhook_payment()` (hanya login yang di-rate-limit).
- **Bukti (kode):** register massal (spam akun), refresh
  berulang (cetakan access token tanpa batas — meski tokennya
  sendiri acak dan tak bisa ditebak), dan tebakan webhook secret
  (secret 32-karakter acak praktis tak bisa di-brute-force online,
  tapi tanpa batas percobaan tetap lebih lemah dari seharusnya).
- **Belum diubah:** menambah rate limit mengubah perilaku
  endpoint publik — diputuskan user (ambang + respons 429).

## Info / by design (terverifikasi, bukan temuan)

- **Admin boleh membayar/melihat pesanan user lain** — disengaja
  di kode (`pay_simulation`, `get_order`: `... and g.user.role !=
  "admin"` → 403 untuk non-admin). Admin adalah peran tepercaya;
  bukan IDOR.
- **CSRF tidak relevan** — auth memakai header `Authorization:
  Bearer`, tanpa cookie/session Flask (grep: tidak ada pemakaian
  `flask.session`). Tidak ada permukaan CSRF.
- **Server header `nginx` tanpa versi** — info minimal, bukan
  temuan. Port Gunicorn `:8002` tidak terjangkau dari luar
  (probe `http://209.97.169.72:8002/api/health` timeout).
- **`sub` JWT non-angka → 500** — hanya bisa terjadi dengan
  token yang ditandatangani secret asli (penyerang luar tidak
  bisa membuatnya). Tetap diperbaiki murah: `int(payload["sub"])`
  kini dibungkus `try/except (TypeError, ValueError)` →
  `InvalidTokenError` (401, bukan 500).

## Kandidat yang dibantah (bukan temuan)

- **SQL injection** — tanpa SQL mentah; semua query via ORM;
  search `q` memakai `ilike` parameter terikat + escape `%`/`_`
  (`_escape_like`); tes injeksi `' OR '1'='1` → 200, total 0
  (tes lama, tetap hijau).
- **IDOR keranjang/pesanan** — keranjang selalu
  `filter_by(user_id=g.user.id)`; `get_order`/`pay_simulation`
  memeriksa pemilik/admin (tes 403 lama tetap hijau); tidak ada
  endpoint yang menerima `user_id` dari client. `role` dari body
  register diabaikan (verifikasi: kirim `"role": "admin"` →
  tetap `"user"`).
- **Alg confusion / JWT `none`** — `jwt.encode` dan `jwt.decode`
  sama-sama mematok `algorithms=["HS256"]`; `type` access/refresh
  dipisah (tes lama tetap hijau). `jwt.decode` PyJWT
  memverifikasi `exp` secara default.
- **Webhook tanpa secret** — tetap fail-secure: tanpa
  `SIM_WEBHOOK_SECRET` → 503 (tes lama hijau); secret
  dibandingkan dengan `hmac.compare_digest`; secret tidak pernah
  di-log.
- **Fallback secret `"test-only-bukan-production"`** — hanya
  tercapai bila `TESTING=True` (raise lebih dulu bila bukan
  testing); jalur produksi tetap tertutup. Temuan barunya adalah
  M-3 (secret pendek), bukan fallback ini.
- **Demo account** — tetap tidak ada (sengaja).
- **`app.run(debug=True)`** — tetap tidak ada; `wsgi.py` hanya
  `app.run(host="127.0.0.1", port=8002)` tanpa debug; Gunicorn
  yang dipakai di VPS.
- **XSS halaman docs** — `templates/docs.html` statis: tanpa
  `<script>`, tanpa input user, tanpa `|safe`; CSP
  `default-src 'self'` melarang inline script. Tidak ada
  permukaan XSS.
- **CORS `*`, `pickle`, `shell=True`, `eval`, `yaml.load`** —
  grep seluruh `tokoapi/` + `wsgi.py`: tidak ada.
- **Mass assignment produk** — `_validate_product` hanya
  menyalin field yang dikenal (`sku`, `name`, `price`, `stock`,
  `category`, `description`).
- **Total pesanan dari client** — `order.total` selalu dihitung
  server dari harga produk × qty; tidak ada field total dari body.
- **`.env` ter-commit** — `.gitignore` memuat `.env`, `*.db`,
  `venv/`; `.env.example` hanya placeholder.
- **Penambahan stok ganda via `_restore_stock` di luar CAS** —
  semua pemanggil kini melewati klaim atomik (M-2); tidak ada
  jalur lain yang memanggil `_restore_stock`.

## Yang terverifikasi aman (tetap)

- **Auth:** Werkzeug `generate/check_password_hash` (scrypt);
  password min 8; JWT HS256 + klaim `type`; access 15 menit,
  refresh 7 hari; token kedaluwarsa → 401.
- **Otorisasi:** `admin_required` di semua endpoint admin;
  pesanan/keranjang terisolasi per user.
- **Validasi:** email regex, nama ≤ 120, harga int > 0, stok
  int ≥ 0, qty int ≥ 1, `bool` ditolak eksplisit; body non-JSON
  → 400; kini juga body JSON non-dict → 400 (L-5).
- **Header:** nosniff, frame deny, referrer no-referrer, CSP
  (kini diperkeras, L-2), HSTS bila HTTPS (baru, L-1);
  `ProxyFix(x_for=1, x_proto=1)`.
- **Atomic:** checkout satu transaksi + rollback; kini
  pengurangan stok atomik (M-1) dan transisi status atomik (M-2).
- **Pembayaran SIMULASI:** label di respons, docs, README;
  webhook butuh secret; transisi status admin dibatasi
  (`TRANSITIONS`).

## File yang diubah (review 2, workspace saja — belum deploy)

- `tokoapi/__init__.py` — secret min 32 karakter; HSTS
  (bila HTTPS) + CSP diperkeras.
- `tokoapi/auth.py` — `MAX_PASSWORD_LEN = 128`,
  `_DUMMY_HASH`, `verify_login_password()` (anti timing),
  `sub` non-angka → `InvalidTokenError`.
- `tokoapi/routes.py` — `_json()` dict-guard;
  `_claim_order_status()` + pemakaian di expiry/bayar/admin;
  checkout stok atomik; `my_orders` pagination 400;
  webhook `order_id` int; cap int64 harga/stok; password maks
  128; hapus produk bersihkan keranjang + `_cart_view` tahan
  yatim; prune dict rate-limit; detail audit `old -> new`.
- `tokoapi/cli.py` — `ADMIN_PASSWORD` maks 128 karakter.
- `requirements.txt` — `PyJWT==2.10.1` → `PyJWT==2.15.1`.
- `tests/test_api.py` — 16 tes baru (total 58, semua hijau,
  2x jalan).
- **Tidak diubah:** `tokoapi/templates/docs.html`,
  `tokoapi/static/docs.css` (sesuai instruksi).

## Sebelum deploy ke VPS (checklist)

1. **Pastikan `JWT_SECRET_KEY` dan `SECRET_KEY` di `/opt/tokoapi/.env`
   ≥ 32 karakter** — bila lebih pendek, aplikasi tidak akan start
   setelah deploy (M-3). Cek panjangnya saja.
2. **Pastikan `SIM_WEBHOOK_SECRET` sudah di-set** (webhook
   fail-secure 503 bila kosong — perilaku lama, tidak berubah).
3. Deploy seperti biasa (rsync + restart systemd `tokoapi`),
   lalu verifikasi live: header `Strict-Transport-Security` ada
   di `https://tokoapi.meyzel.my.id/`, dan jalankan ulang
   `python -m unittest discover -s tests` (58 tes).
4. **Keputusan user yang masih terbuka:** M-4 (rate limit
   lintas IP/worker), M-5 (rotasi/blacklist refresh), M-6 (cron
   kedaluwarsa), L-12 (pagination admin orders), L-13 (enumerasi
   email register), L-14 (rate limit register/refresh/webhook),
   plus pengecekan VPS yang belum bisa dilakukan dari sini
   (Nginx, systemd, `.env`, jumlah worker — SSH sesi ini ditolak).
