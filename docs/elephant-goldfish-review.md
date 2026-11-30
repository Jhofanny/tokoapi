# TokoAPI — Elephant-Goldfish Review

Tanggal: 2026-11-30. Status: preview (bukan live resmi, belum masuk portofolio).
Sumber yang dibaca: `README.md`, `docs/superpowers/specs/2026-11-30-tokoapi-design.md`,
`docs/superpowers/plans/2026-11-30-tokoapi.md`, `docs/security-review.md`,
`docs/skills-used.md`, kode produksi `tokoapi/__init__.py`, `models.py`, `auth.py`,
`routes.py`, `cli.py`, `wsgi.py`, `requirements.txt`, `.env.example`,
`tests/test_api.py` (42 tes). Tidak ada file yang diubah dalam review ini.

## Metode — dan batas kejujurannya

Skill `elephant-goldfish` meminta goldfish reviewer yang independen (subagent
baru, tanpa riwayat chat, hanya draf + file yang dirujuk). Di kedalaman ini
(depth 2/2) subagent tidak bisa di-spawn, jadi review ini adalah
**aproksimasi self-review dalam satu konteks** — bukan goldfish sejati.
Mitigasinya: bagian Goldfish di bawah sengaja ditulis dengan menantang tiap
asumsi Elephant seolah tanpa konteks sebelumnya, dan tiap temuan diverifikasi
ulang ke baris kode yang dikutip, bukan dari ingatan draf. Keputusan
arsitektur tetap di tangan user; review ini bukan pengganti tes.

Lima tahap skill dijalankan dalam bentuk ringkas: (1) zoom-out,
(2) uji pemahaman (parafrase), (3) kritik (temuan berprioritas),
(4) zoom-out menengah, (5) kesiapan implementasi + drift check.

---

# BAGIAN 1 — ELEPHANT: Draf spesifikasi lengkap

## 1.1 Tujuan

REST API e-commerce tingkat lanjut (Flask + SQLite) sebagai proyek
portofolio ke-5: latihan pola API nyata — auth JWT, keranjang, checkout
dengan kunci stok, pembayaran simulasi + webhook simulasi, audit log.
**Bukan toko sungguhan**: tidak ada gateway pembayaran asli di mana pun,
tidak ada uang sungguhan, tidak ada pengiriman, upload gambar, atau email.

## 1.2 Pengguna dan peran

| Peran | Cara dibuat | Hak |
|---|---|---|
| `user` | `POST /api/auth/register` (email + nama + password ≥ 8 karakter) | Keranjang, checkout, pesanan, dan bayar milik sendiri |
| `admin` | Hanya via CLI `flask seed-admin` (env `ADMIN_EMAIL` + `ADMIN_PASSWORD`, gagal bila kosong — tanpa akun default) | Semua hak user + CRUD produk, kelola semua pesanan, audit log |

Tidak ada endpoint untuk menaikkan peran, ganti password, reset password,
atau logout. Satu-satunya jalan menjadi admin adalah CLI di server.

## 1.3 Model data

- **User**: id, email (unik), name, password_hash (Werkzeug), role
  (`user`/`admin`), created_at.
- **Product**: id, sku (unik), name, description, price (integer rupiah,
  > 0), stock (integer ≥ 0), category, created_at.
- **CartItem**: (user_id, product_id) unik, qty ≥ 1.
- **Order**: id, user_id, status, total, payment (`SIMULASI`),
  payment_note, expires_at, created_at; item via **OrderItem** yang
  menyimpan snapshot `product_name` + `price` saat checkout.
- **AuditLog**: id, user_id (boleh NULL = sistem/webhook), action,
  entity_type, entity_id, detail (maks 500 karakter), created_at.

Status pesanan: `menunggu_bayar | dibayar | gagal | kedaluwarsa |
dibatalkan | dikirim | selesai`.

## 1.4 Endpoint (23 rute)

Base lokal `http://127.0.0.1:8002`; preview `https://tokoapi.meyzel.my.id`
(DNS A `tokoapi` → 209.97.169.72 kemungkinan belum ada; certbot menyusul).

| Metode | Jalur | Auth | Perilaku |
|---|---|---|---|
| GET | `/` | — | Halaman dokumentasi HTML |
| GET | `/api/health` | — | `{"status":"ok","service":"tokoapi"}` |
| POST | `/api/auth/register` | — | 201 user (tanpa token, tanpa password); duplikat 409; email/password tak valid 400 |
| POST | `/api/auth/login` | — | 200 access + refresh + user; salah 401; 5 gagal/15 mnt → 429 |
| POST | `/api/auth/refresh` | refresh token di body | 200 access baru; token salah/tipe salah 401 |
| GET | `/api/me` | Bearer access | Profil sendiri |
| GET | `/api/products` | — | List publik; `q` (nama, ilike, wildcard di-escape), `category` (cocok persis), `min_price`/`max_price`, `page`/`per_page` (default 10, maks 50); respons `{items, total, page, per_page, pages}` |
| GET | `/api/products/<id>` | — | Detail; 404 bila tak ada |
| POST | `/api/products` | Admin | 201; sku duplikat 409; validasi 400 |
| PUT | `/api/products/<id>` | Admin | Ubah parsial; sku duplikat 409 |
| DELETE | `/api/products/<id>` | Admin | 200 `{"message":"produk dihapus"}` |
| GET | `/api/cart` | Bearer | Keranjang sendiri + total (harga saat ini) |
| POST | `/api/cart` | Bearer | Tambah (qty dijumlah bila item sudah ada); qty > stok → 400; 201 |
| PUT | `/api/cart/<product_id>` | Bearer | Ubah qty; qty > stok → 400; item tak ada 404 |
| DELETE | `/api/cart/<product_id>` | Bearer | Hapus item; tak ada 404 |
| POST | `/api/checkout` | Bearer | 201 order `menunggu_bayar`, total dihitung, stok dikurangi (dikunci), keranjang dikosongkan; keranjang kosong 400; stok kurang 400 |
| GET | `/api/orders` | Bearer | Pesanan sendiri, terbaru dulu; `page`/`per_page` (default 10, maks 50); respons `{items, total, page, per_page}` (tanpa `pages`) |
| GET | `/api/orders/<id>` | Bearer | Detail; bukan pemilik (kecuali admin) 403; kedaluwarsa saat dibaca → 410 + status `kedaluwarsa` |
| POST | `/api/orders/<id>/pay-simulation` | Bearer | Body `{"result":"berhasil"\|"gagal"}`; berhasil → `dibayar` (stok tetap berkurang), gagal → `gagal` (stok kembali); sudah dibayar/diproses → 409; kedaluwarsa → 410 |
| POST | `/api/webhooks/payment-simulation` | Header `X-Webhook-Secret` | Body `{"order_id","status":"dibayar"\|"gagal"}`; secret salah 403; secret belum di-set 503; efek sama dengan pay-simulation |
| GET | `/api/admin/orders` | Admin | Semua pesanan; filter `?status=`; tanpa pagination |
| PUT | `/api/admin/orders/<id>` | Admin | Transisi (lihat 1.5); tak valid 400 |
| GET | `/api/admin/audit-logs` | Admin | 100 terbaru; `{items, total}` |

Semua error berbentuk `{"error": "<pesan Indonesia>"}`; 404/405/500
juga JSON. Header keamanan di semua respons: nosniff, frame DENY,
referrer no-referrer, CSP `default-src 'self'`.

## 1.5 Aturan bisnis

- **Stok — satu sumber kebenaran, tanpa kolom `reserved`.** `Product.stock`
  langsung dikurangi saat checkout; dikembalikan hanya bila bayar gagal,
  order kedaluwarsa, atau admin membatalkan order `menunggu_bayar`.
  Bayar berhasil → stok berkurang permanen. Harga dan nama produk
  di-snapshot ke `OrderItem` saat checkout.
- **Checkout 30 menit.** Order `menunggu_bayar` punya `expires_at` =
  checkout + 30 menit. Kedaluwarsa bersifat **malas (lazy)**: baru
  diproses saat order dibaca (`GET /api/orders`, `GET /api/orders/<id>`,
  `GET /api/admin/orders`) atau dibayar — tanpa cron/scheduler.
- **Pembayaran simulasi, dua jalur satu logika.** `pay-simulation`
  (pemilik order, atau admin) dan webhook (secret) sama-sama memanggil
  `_apply_payment_result`: berhasil → `dibayar`, gagal → `gagal` +
  stok kembali. Webhook fail-secure: tanpa `SIM_WEBHOOK_SECRET` → 503.
- **Transisi admin yang diizinkan:** `menunggu_bayar → dibatalkan`
  (stok kembali), `dibayar → dikirim`, `dikirim → selesai`. Selain itu 400.
  Tidak ada pembatalan order yang sudah dibayar, tidak ada refund.
- **Auth JWT (PyJWT langsung, tanpa Flask-JWT-Extended).** Access 15
  menit, refresh 7 hari, HS256, klaim `sub`/`role`/`type`/`jti`/`iat`/`exp`.
  `jti` dibuat tapi tidak pernah disimpan atau diperiksa. Refresh hanya
  menerbitkan access baru; refresh token yang sama bisa dipakai berulang
  sampai kedaluwarsa. Role untuk otorisasi diambil dari DB per request
  (klaim `role` di token tidak dipakai).
- **Rate limit login**: 5 gagal / 15 menit per pasangan (IP, email) →
  429, disimpan in-memory (`app.login_attempts`). Login berhasil
  menghapus hitungan pasangan itu. Tidak ada rate limit di endpoint lain.
- **Validasi input**: email regex, password min 8, harga int > 0, stok
  int ≥ 0, qty int ≥ 1, `bool` ditolak eksplisit, body non-JSON → 400,
  search `q` memakai `ilike` parameter terikat + escape `%`/`_`.
- **Keamanan start-up (fail-secure)**: tanpa `JWT_SECRET_KEY`/`SECRET_KEY`
  di env (dan bukan mode TESTING) → `RuntimeError` saat start. Tanpa
  `debug=True`; Gunicorn 2 worker di `127.0.0.1:8002`; `ProxyFix(x_for=1,
  x_proto=1)`. Tanpa akun demo bawaan (sengaja).
- **Audit log**: dicatat untuk register, CRUD produk, checkout, bayar
  simulasi (berhasil/gagal), kedaluwarsa (aktor NULL), dan perubahan
  status oleh admin.
- **Deploy**: `/opt/tokoapi`, systemd `tokoapi`, Nginx
  `tokoapi.meyzel.my.id`. Tes: 42 tes unittest (`tests/test_api.py`).

## 1.6 Asumsi yang dibuat (dicatat eksplisit di sumber)

1. Satu transaksi DB per checkout cukup untuk menjaga stok (SQLite).
2. Kedaluwarsa malas cukup — order yang tak pernah dibaca akan
   kedaluwarsa "nanti saat dibaca".
3. Access token pendek (15 menit) cukup membatasi dampak refresh token
   yang tidak bisa dicabut.
4. Rate limit in-memory cukup untuk preview (2 worker = 2 ember).
5. Stok yang tampil = stok fisik dikurangi cadangan; pembeli tidak perlu
   membedakan stok tersedia vs stok terkunci.
6. Harga saat checkout = harga produk saat ini; perubahan harga admin
   di antara tambah-keranjang dan checkout diterima diam-diam.
7. Satu secret webhook statis cukup untuk simulasi; tidak perlu
   signature atas body, timestamp, atau idempotency key.
8. Menghapus produk kapan saja aman (tidak ada guard di endpoint hapus).
9. `ORDER_EXPIRY_MINUTES` di config dan konstanta 30 menit di routes
   dianggap sama (keduanya 30).
10. API dipakai dari origin yang sama / non-browser, sehingga tidak
    butuh CORS dan tidak butuh versioning (`/api/v1`).

## 1.7 Batasan yang dicatat di README

- Refresh token tidak di-blacklist: bila dicuri, berlaku sampai
  kedaluwarsa (7 hari).
- Kedaluwarsa malas tanpa cron.
- Race stok paralel tidak dijamin urutannya oleh SQLite.
- Tanpa akun demo bawaan (sengaja).

---

# BAGIAN 2 — GOLDFISH: Tinjauan mata segar

Seorang pembaca yang hanya memegang draf di atas + kode akan bertanya:
apakah draf ini cukup untuk membangun ulang sistem yang sama tanpa
menebak-nebak? Jawabannya: sebagian besar ya — tapi ada lubang yang
tidak terlihat dari dalam draf.

## 2.1 Zoom-out — kompromi palsu dan alternatif yang terlewat

1. **"Satu transaksi DB (atomic)" adalah klaim yang tidak dibuktikan
   kode.** Checkout melakukan cek-lalu-kurangi (`if item.qty >
   item.product.stock` lalu `prod.stock -= item.qty`) di Python tanpa
   `SELECT ... FOR UPDATE`, tanpa `UPDATE ... WHERE stock >= qty`, dan
   tanpa constraint `CHECK (stock >= 0)` di model. Di SQLite + Gunicorn
   2 worker (2 proses, 2 koneksi), dua checkout untuk stok terakhir
   bisa sama-sama lolos cek lalu sama-sama mengurangi → stok negatif.
   Alternatif yang tidak dipertimbangkan di design doc: update atomik
   bersyarat + constraint DB sebagai jaring pengaman terakhir.
2. **Dua penulis ke satu state machine tanpa kunci.** Pay-simulation
   dan webhook adalah dua jalur masuk ke transisi yang sama, dan
   keduanya hanya mengecek `status == "menunggu_bayar"` lalu mengubah.
   Tidak ada lock, tidak ada idempotency key, tidak ada versi baris.
   Ini bukan "satu jalur" — ini dua jalur yang kebetulan memanggil
   fungsi yang sama.
3. **"Satu sumber kebenaran stok" mengorbankan keterbacaan.**
   `Product.stock` mencampur stok fisik dan cadangan. Pembeli melihat
   produk "habis" padahal stoknya hanya terkunci order orang lain yang
   mungkin sudah kedaluwarsa tapi belum dibaca (lihat H3). Kolom
   `reserved` yang ditolak di design doc justru menjawab ini — trade-off
   itu dicatat, tapi dampaknya ke tampilan stok tidak dicatat.
4. **Arsitektur preview tidak bisa naik kelas tanpa tulis ulang.**
   Rate limit in-memory, expiry malas, dan SQLite adalah tiga keputusan
   yang masing-masing "cukup untuk preview" tapi ketiganya harus diganti
   bersamaan saat naik ke produksi. Tidak ada catatan migrasi.

## 2.2 Uji pemahaman — parafrase

> TokoAPI adalah katalog + keranjang + checkout. Pembeli mendaftar,
> mengisi keranjang, lalu checkout: saat itu juga stok dipotong dan
> mereka punya 30 menit untuk "membayar" lewat tombol simulasi atau
> webhook simulasi. Kalau tidak bayar, stok seharusnya kembali — tapi
> hanya kalau ada yang membuka order itu. Admin mengatur produk dan
> menggeser status pesanan maju (bayar → kirim → selesai) atau
> membatalkan yang belum dibayar. Semua aksi penting dicatat di audit
> log. Pembayaran tidak nyata.

Parafrase ini mudah dibuat — kecuali satu hal yang **tidak bisa
dipastikan dari draf**: apa yang terjadi pada stok bila order
kedaluwarsa *dan tidak pernah dibuka siapa pun*? Draf menjawabnya
("tetap terkunci") hanya di catatan kaki batasan, bukan di aturan
bisnis utama. Itu tanda spesifikasinya belum jujur soal kasus ini.

## 2.3 Kritik — temuan berprioritas

### HIGH

**H1 — Race stok paralel bisa membuat stok negatif (asumsi 1 runtuh).**
`routes.py: checkout()` cek stok lalu kurangi di Python; tidak ada lock
baris, update bersyarat, atau `CHECK (stock >= 0)` di `models.py`.
Gunicorn `-w 2` (lihat `wsgi.py` + README) berarti dua proses dengan
ember rate-limit dan koneksi DB terpisah. Dua checkout bersamaan untuk
stok terakhir sama-sama lolos cek. Tes yang ada hanya menguji stok
kurang secara sekuensial (`test_checkout_insufficient_stock_400...`),
tidak ada tes paralel. Perbaikan: `UPDATE products SET stock =
stock - :qty WHERE id = :id AND stock >= :qty` + cek jumlah baris
terpengaruh, plus constraint `CHECK (stock >= 0)` sebagai jaring
pengaman; atau antrekan/kunci eksplisit bila pindah dari SQLite.

**H2 — Refresh token dicuri = akses 7 hari, tanpa cara mencabut
(asumsi 3 menutupi risiko yang salah).** Refresh token tidak
di-blacklist, tidak dirotasi (endpoint `/api/auth/refresh` hanya
menerbitkan access baru; token lama tetap berlaku), `jti` dibuat di
`auth.py: _encode()` tapi tidak pernah disimpan/divalidasi, tidak ada
endpoint logout, dan endpoint refresh **tidak di-rate-limit**.
Kalimat README "access token pendek membatasi dampak" menyesatkan:
yang dicuri adalah refresh token itu sendiri, dan ia berlaku 7 hari
penuh. Perbaikan minimal: rotasi refresh (terbitkan refresh baru +
invalidasi yang lama) + simpan `jti` dengan status; ideal: blacklist /
daftar refresh aktif di DB. Keputusan ini perlu persetujuan user karena
mengubah kontrak auth.

**H3 — Kedaluwarsa malas: stok bisa terkunci selamanya (asumsi 2
runtuh untuk kasus yang paling umum).** `_expire_if_needed` hanya
dipanggil dari `_order_or_404` (detail order + bayar + webhook +
admin ubah status) dan dari list `GET /api/orders` dan
`GET /api/admin/orders`. Tidak dipanggil dari checkout, keranjang,
atau `GET /api/products`. Akibatnya: pembeli yang checkout lalu
menutup aplikasi tanpa pernah membuka order lagi membuat stok terkunci
tanpa batas waktu; `GET /api/products` terus menampilkan stok berkurang
untuk produk yang sebenarnya tersedia. Tidak ada cron, tidak ada
penyapuan saat checkout, tidak ada endpoint "sweep". Perbaikan minimal:
panggil expiry check untuk produk terkait saat checkout/list produk,
atau tambahkan cron/systemd timer yang menyapu order kedaluwarsa.

**H4 — Hapus produk tanpa guard merusak keranjang, checkout, dan
riwayat order.** `delete_product` (`routes.py`) menghapus produk tanpa
mengecek apakah produk ada di keranjang aktif, di order
`menunggu_bayar` (stok sedang dikunci), atau di order lama. Model tidak
punya `ondelete`/cascade dan tidak ada `PRAGMA foreign_keys` di kode:
`CartItem`/`OrderItem` yang menunjuk produk yang sudah dihapus menjadi
tanggungan yatim. Dampak konkret: `_cart_view` mengakses
`item.product.price` → `AttributeError` → 500 untuk pemilik keranjang;
checkout dengan item yatim juga 500 (ditangkap generik, "checkout
gagal"); `_restore_stock` melewatkan produk yang `None` secara diam-diam
sehingga stok cadangan hilang tanpa jejak. Perbaikan: tolak hapus bila
produk ada di keranjang/order aktif (409), atau soft-delete
(`is_active`) dan sembunyikan dari list publik.

**H5 — Dua jalur bayar bisa balapan dan menghasilkan status vs stok
yang tidak konsisten.** `pay_simulation` dan `webhook_payment`
sama-sama mengecek status lalu memanggil `_apply_payment_result` tanpa
lock/transaksi yang mengunci baris order. Skenario: pay `berhasil` dan
webhook `gagal` bersamaan untuk order yang sama — keduanya lolos cek
`menunggu_bayar`; hasil akhir tergantung urutan commit: bisa
`dibayar` **dengan** stok dikembalikan (oversell di kemudian hari)
atau `gagal` **tanpa** stok kembali (stok hilang). Webhook juga tanpa
idempotency key, tanpa signature atas body/timestamp — hanya header
secret statis yang dibandingkan (`hmac.compare_digest`, bagus) — dan
tanpa pencocokan jumlah: webhook bisa menandai order apa pun
`dibayar` tanpa membuktikan ada pembayaran sebesar `total`. Untuk
simulasi ini mungkin diterima, tapi harus dicatat sebagai keputusan,
bukan kebetulan. Perbaikan: kunci baris order dalam transaksi
(`SELECT ... FOR UPDATE` / update bersyarat `WHERE status =
'menunggu_bayar'`), tambah idempotency key, dan cocokkan `total` bila
webhook kelak membawa jumlah.

**H6 — Rate limit in-memory per worker + kunci (IP, email), dan
tidak ada rate limit di tempat lain.** `app.login_attempts` hidup di
memori tiap worker: 2 worker = batas efektif 10 gagal, bukan 5;
restart Gunicorn mereset semuanya (sudah dicatat di security-review,
belum di README). `ProxyFix(x_for=1)` mempercayai `X-Forwarded-For`
satu hop — keamanan kunci IP sepenuhnya bergantung pada Nginx
menimpa/menambah header dengan benar; akses langsung ke `:8002`
atau konfigurasi proxy yang meneruskan header apa adanya membuka
pintu spoofing IP (pola yang sama dengan temuan HIGH pentest
StockFlow: bypass via `X-Forwarded-For`). Kunci (IP, email) juga
berarti penyerang dari banyak IP, atau mencoba banyak email, tidak
pernah kena batas. Dan tidak ada rate limit sama sekali di register
(enumerasi email: 409 = "email sudah terdaftar"), refresh, checkout,
atau webhook. Perbaikan: simpan hitungan di SQLite/Redis bersama,
kunci juga per email saja + per IP saja, tambah batas di register dan
refresh; dokumentasikan asumsi Nginx.

### MEDIUM

**M1 — Bug audit log: detail transisi selalu "X → X".**
`admin_update_order`: `order.status = new_status` dieksekusi
**sebelum** `_audit(..., f"{order.status} -> {new_status}")`, jadi
detail yang tercatat adalah `"dikirim -> dikirim"`. Audit kehilangan
justru informasi yang paling dicari (dari mana ke mana). Perbaikan
satu baris: simpan `old_status` sebelum mengubah.

**M2 — Audit tidak atomik dengan entitasnya.** Register, create
product, dan update product melakukan `commit()` dua kali (entitas
dulu, audit kemudian). Bila commit audit gagal, entitas ada tanpa
jejak audit — persis jejak yang dibutuhkan saat insiden. Perbaikan:
satu commit untuk entitas + audit.

**M3 — Pagination tidak konsisten dan sebagian tidak
terdokumentasi.** `/api/products` mengembalikan `pages`;
`/api/orders` tidak; `/api/admin/orders` tanpa pagination sama sekali
(muat **semua** order ke memori); `/api/admin/audit-logs` limit 100
hardcode tanpa filter dan `total` = jumlah baris yang dikembalikan,
bukan total sebenarnya (menyesatkan). `GET /api/orders?page=abc`
melempar `ValueError` tanpa `try` → 500, padahal produk mengembalikan
400 untuk kasus yang sama. `GET /api/orders` juga memuat semua order
user lalu slice di Python. Perbaikan: samakan bentuk respons
(`pages` di semua list), validasi `page`/`per_page` di satu helper,
pagination DB (`offset/limit`) untuk admin orders, dan `total` yang
jujur di audit-logs.

**M4 — Validasi longgar dan pesan error menyesatkan.**
(a) `_json()`: body JSON malformed menghasilkan `{}` (karena
`get_json(silent=True) or {}`), sehingga register dengan JSON rusak
menjawab "email tidak valid", bukan "body harus JSON".
(b) Email tanpa batas panjang; password tanpa batas atas (password
sangat panjang memperlambat hashing — DoS ringan) dan tanpa aturan
kompleksitas (hanya ≥ 8).
(c) Field `role` di body register diabaikan diam-diam (selalu
`"user"`) — klien bisa mengira berhasil mendaftar sebagai admin.
(d) `min_price` negatif lolos; `min_price > max_price` diam-diam
mengembalikan list kosong, bukan 400.
(e) `q` hanya mencari `name`, bukan `sku`/`description` — tidak
dinyatakan di README.

**M5 — Harga bisa berubah diam-diam antara keranjang dan checkout
(asumsi 6).** `_cart_view` dan checkout memakai harga produk saat
ini; tidak ada snapshot harga di keranjang, tidak ada peringatan bila
harga berubah sejak item ditambah. Pembeli bisa checkout dengan total
berbeda dari yang ia lihat. Perbaikan: snapshot harga saat tambah ke
keranjang, atau kembalikan peringatan/perbandingan di respons
checkout.

**M6 — Tidak ada manajemen akun/admin sama sekali.** Tanpa endpoint
promote admin, ganti password, atau reset password, satu-satunya admin
dibuat via CLI di server. Bila akun admin terkunci/hilang (atau
password-nya lupa), pemulihan hanya bisa lewat akses server — dan
tidak ada prosedur terdokumentasi untuk itu. Minimal: dokumentasikan
prosedur darurat (re-seed admin baru) di README.

**M7 — GET yang bermutasi + waktu yang rapuh.** `_expire_if_needed`
melakukan `db.session.commit()` di dalam handler GET — membaca order
mengubah DB. `expires_at` disimpan sebagai `DateTime` naive (SQLite
menghilangkan tz) lalu dibandingkan dengan
`.replace(tzinfo=timezone.utc)` — benar hanya selama backend tetap
SQLite/UTC-naive; pindah ke Postgres `timestamptz` bisa pecah.
Tidak ada index pada `orders.status`/`expires_at`, jadi penyapuan
expiry (bila kelak ada cron) akan full-scan. Perbaikan: simpan
UTC-naive secara eksplisit + komentar, atau pakai `DateTime(timezone=True)`.

**M8 — Webhook tidak memvalidasi `order_id`.** `order_id` hilang →
404 "pesanan tidak ditemukan" (seharusnya 400: body tak valid);
`order_id` bertipe salah tidak divalidasi sebelum `db.session.get`.
Tidak ada pencocokan `total`/jumlah pembayaran (lihat H5).

**M9 — Config mati (drift kecil tapi nyata).**
`ORDER_EXPIRY_MINUTES = 30` di `__init__.py` tidak pernah dibaca —
`routes.py` memakai konstanta hardcoded `ORDER_EXPIRY =
timedelta(minutes=30)`. `LOGIN_WINDOW_SECONDS` hardcoded `15 * 60`
tanpa jalan env. Mengubah config tidak mengubah perilaku; ini jebakan
untuk pengelola berikutnya. Perbaikan: routes membaca config.

**M10 — CORS, versioning, dan batas body tidak diputuskan.**
Tidak ada CORS (apakah JS dari origin lain boleh memanggil API ini?
Frontend portofolio akan diblokir browser bila beda origin), tidak
ada `/api/v1` (perubahan breaking kelak tanpa jalur migrasi), tidak
ada batas ukuran body request. Ketiganya tidak disebut di design doc
— ketiadaan keputusan adalah keputusan yang tidak tercatat.

### LOW

- **L1 — Drift dokumen vs kode** (lihat §2.5): plan menyebut
  `scripts/seed_admin.py`, realisasi `tokoapi/cli.py` (perintah Flask
  `seed-admin`); design doc menyebut detail audit "JSON", kode
  `String(500)`; design doc menulis refresh "rotate ... dengan
  menerbitkan access baru saja" — kalimat yang kontradiktif, karena
  tidak ada rotasi.
- **L2 — Bentuk error tanpa kode mesin.** Semua error hanya string
  Indonesia; klien harus parse teks. Kode 410 (kedaluwarsa) dan 503
  (webhook belum dikonfigurasi) ada di kode tapi tidak di tabel
  endpoint README.
- **L3 — Commit di tengah loop list.** `my_orders`/`admin_orders`
  memanggil `_expire_if_needed` (yang commit per order) di dalam loop
  — bila gagal di tengah, sebagian order kedaluwarsa, sebagian tidak.
- **L4 — Checkout menelan kesalahan.** `except Exception: rollback`
  → 500 generik tanpa logging; tidak ada modul logging di kode
  produksi yang dibaca, jadi kesalahan DB tidak terlacak.
- **L5 — Tanpa retensi/penghapusan data.** Audit log tumbuh tanpa
  batas; tidak ada soft-delete produk; tidak ada hapus akun.
- **L6 — Celah tes.** 42 tes hijau, tapi tidak ada tes: race paralel,
  expiry tanpa dibaca, hapus produk yang ada di keranjang/order,
  replay/race webhook, refresh dicuri, atau `page=abc` di
  `/api/orders`.
- **L7 — Klaim `role` di JWT tidak dipakai** (otorisasi membaca DB
  per request — itu bagus), tapi klaim itu jadi dead weight yang
  membingungkan pembaca.
- **L8 — Filter/sort tak lengkap.** Filter `category` cocok persis
  dan case-sensitive; tidak ada filter `status` di `/api/orders`
  user (hanya admin); urutan produk selalu `id`.
- **L9 — Stok tampil tanpa penjelasan.** Respons produk tidak punya
  field `reserved`/`available`, jadi konsumen API tidak bisa
  membedakan stok tersedia vs terkunci order lain.
- **L10 — `login_required` hanya menangkap `ExpiredSignatureError` /
  `InvalidTokenError`.** Payload tak terduga (mis. `sub` bukan angka)
  → 500, bukan 401. Hampir tidak terjangkau karena token
  ditandatangani server — tetap layak dibungkus.

## 2.4 Zoom-out menengah — apa yang berubah setelah kritik

Tiga temuan HIGH (H1, H2, H3) bukan cacat kecil di pinggir — ketiganya
menyerang janji inti di README: "stok dikunci ... satu transaksi DB
(atomic)", "kedaluwarsa 30 menit", dan "access pendek membatasi
dampak". Setelah kritik, draf spesifikasi harus jujur bahwa:

- Stok **belum** aman dari race; "atomic" di README berarti "satu
  commit", bukan "satu operasi atomik yang terkunci".
- Kedaluwarsa 30 menit **hanya berlaku bila order dibaca**; tanpa itu
  tidak ada batas waktu yang ditegakkan.
- Refresh token adalah **kredensial 7 hari yang tidak bisa dicabut**,
  bukan sekadar "batasan yang diketahui".

Tidak ada temuan yang mengubah tujuan produk — TokoAPI tetap layak
sebagai preview/portofolio — tapi status "preview" harus dipertahankan
sampai H1–H3 diputuskan: perbaiki, terima secara eksplisit, atau
turunkan klaim di README.

## 2.5 Drift check — dokumen vs kode

| # | Dokumen | Kode | Penilaian |
|---|---|---|---|
| D1 | Plan: `scripts/seed_admin.py` | `tokoapi/cli.py`, perintah Flask `seed-admin` | Drift — perbarui plan |
| D2 | Design doc: detail audit "JSON" | `AuditLog.detail` = `String(500)` | Drift — perbarui design doc |
| D3 | Design doc: refresh "rotate ... menerbitkan access baru saja" | `refresh()` tidak merotasi apa pun | Kalimat menyesatkan — perbaiki |
| D4 | `__init__.py`: `ORDER_EXPIRY_MINUTES = 30` | `routes.py`: `ORDER_EXPIRY` hardcoded 30 mnt | Config mati — satukan |
| D5 | README: "satu transaksi DB (atomic)" (checkout) | Cek-lalu-kurangi tanpa lock | Klaim berlebih — lunakkan atau perbaiki kode |
| D6 | README: rate limit "5 gagal dalam 15 menit → 429" | Per worker in-memory; efektif 10 dengan 2 worker | Klaim kurang presisi — tambahkan catatan |
| D7 | Plan tugas 10: certbot bila DNS mengarah | DNS `tokoapi` kemungkinan belum ada (README) | Bukan drift — status deploy tertunda, dicatat benar |
| D8 | `tests/test_api.py`: 42 tes | Dihitung: 42 metode `def test_` | Cocok |
| D9 | README: 23 rute di tabel | `routes.py` (21) + `/` + `/api/health` | Cocok (23 rute) |

## 2.6 Kesiapan implementasi

Seorang implementer baru yang hanya memegang draf ini **bisa** membangun
ulang ~90% perilaku — endpoint, status, dan aturan stok utama sudah
lengkap. Yang **belum** cukup detail untuk dibangun tanpa menebak:

1. Perilaku konkurensi (H1, H5) — tidak ada spesifikasi locking.
2. Siklus hidup refresh token (H2) — rotasi/blacklist belum diputuskan.
3. Penegakan kedaluwarsa (H3) — siapa yang menyapu, kapan.
4. Semantik hapus produk (H4) — guard vs soft-delete belum diputuskan.
5. Bentuk error/pagination yang konsisten (M3, L2) — belum ada kontrak
   respons standar.
6. CORS/versioning (M10) — belum diputuskan.

---

# BAGIAN 3 — Keputusan yang perlu dibuat user

1. **H1 race stok**: terima risiko untuk preview, atau perbaiki dengan
   update bersyarat + constraint `CHECK (stock >= 0)`?
2. **H2 refresh token**: terima 7 hari tanpa cabut, atau implementasi
   rotasi + daftar refresh aktif (butuh tabel/migrasi)?
3. **H3 expiry**: tambah cron/systemd timer penyapu, atau panggil
   expiry check saat checkout/list produk, atau terima stok terkunci
   sampai dibaca?
4. **H4 hapus produk**: tolak hapus bila dipakai (409), atau
   soft-delete?
5. **H5 dual jalur bayar**: tambah kunci baris + idempotency key
   webhook, atau terima risiko race untuk simulasi?
6. **H6 rate limit**: pindah ke penyimpanan bersama (SQLite/Redis),
   atau terima batas per worker + dokumentasikan asumsi Nginx?
7. **M1 audit**: perbaiki satu baris (`old_status`) — tidak perlu
   persetujuan, bisa langsung.
8. **M3/M4**: samakan kontrak pagination + validasi — perlu diputuskan
   bentuk respons standar sebelum ada konsumen tetap.

Temuan yang ditolak user agar dicatat di sini beserta alasannya
(belum ada penolakan — menunggu keputusan user).
