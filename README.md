# TokoAPI

REST API e-commerce tingkat lanjut — Flask + SQLite. Preview (bukan live
resmi, belum masuk portofolio).

> **Pembayaran di API ini SIMULASI** — tanpa gateway asli, tanpa uang
> sungguhan. Sama seperti QRIS KasirKu yang juga simulasi. Endpoint
> bayar dan webhook hanya mengubah status pesanan untuk latihan.

## Fitur

- **Auth JWT**: register/login, access token (15 menit) + refresh token
  (7 hari), peran `admin` / `user`. Login di-rate-limit: 5 gagal dalam
  15 menit per (IP, email) + 10 gagal per email lintas IP → 429.
  Refresh token dirotasi (token lama tidak berlaku setelah dipakai)
  dan bisa dicabut lewat `POST /api/auth/logout`; token yang sudah
  dicabut dipakai lagi berarti dicuri → semua token user dicabut.
  Register/refresh/webhook juga di-rate-limit (10/jam, 30/15 mnt,
  30/15 mnt per IP).
- **Produk**: CRUD oleh admin; list publik dengan search (`q`), filter
  (`category`, `min_price`, `max_price`), pagination (`page`, `per_page`
  maks 50).
- **Keranjang**: tambah/ubah/hapus per user, cek stok.
- **Checkout**: kunci stok saat checkout (status `menunggu_bayar`,
  kedaluwarsa 30 menit), hitung total, kosongkan keranjang — satu
  transaksi DB (atomic).
- **Pembayaran SIMULASI**: `pay-simulation` (`berhasil`/`gagal`) dan
  webhook simulasi (`X-Webhook-Secret`). Berhasil → `dibayar`, stok
  berkurang permanen. Gagal/kedaluwarsa → stok dikembalikan.
- **Admin**: kelola pesanan (transisi status, pagination
  `?page=&per_page=`) + audit log aktivitas (`/api/admin/audit-logs`).
- **Keamanan**: password di-hash (Werkzeug), validasi input ketat,
  query parameterized (SQLAlchemy ORM), JWT secret dari env tanpa
  fallback (aplikasi gagal start bila kosong di production), tanpa
  `debug=True`, header keamanan (nosniff, frame deny, CSP).
- **Halaman docs**: `GET /` — daftar endpoint + aturan stok (HTML
  responsif, dicek 390px & desktop).

## Batasan yang diketahui

- Refresh token yang diterbitkan sebelum rotasi (tanpa baris DB)
  ditolak — pengguna cukup login ulang sekali setelah deploy.
- Kedaluwarsa order ditegakkan dua lapis: malas saat order dibaca /
  dibayar, plus penyapu systemd timer tiap 15 menit
  (`flask --app wsgi sweep-expired-orders`) yang mengembalikan stok.
- Stok dicek dan dikunci dalam satu transaksi SQLite; dua checkout
  bersamaan untuk stok terakhir tidak dijamin urutannya oleh DB
  se-kuat database server (batasan SQLite).
- Register dengan email yang sudah terdaftar tetap menjawab 409, tapi
  pesannya generik ("email tidak dapat digunakan") agar tidak
  membocorkan keberadaan email.
- Tanpa akun demo bawaan (sengaja: akun default = temuan keamanan).

## Jalankan lokal

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env   # isi JWT_SECRET_KEY, SECRET_KEY, SIM_WEBHOOK_SECRET
export $(grep -v '^#' .env | xargs)   # atau: set -a; source .env; set +a
```

Buat tabel + admin awal (`seed-admin` membuat tabel bila belum ada):

```bash
ADMIN_EMAIL=admin@toko.local ADMIN_PASSWORD='YangKuat123' \
  ./venv/bin/flask --app wsgi seed-admin
```

Lalu jalankan:

```bash
./venv/bin/gunicorn -w 2 -b 127.0.0.1:8002 wsgi:app
# atau dev saja: ./venv/bin/flask --app wsgi run -p 8002
```

Tes:

```bash
./venv/bin/python -m unittest discover -s tests -v   # 73 tes
```

## Endpoint

Base URL lokal: `http://127.0.0.1:8002`. Preview VPS:
`https://tokoapi.meyzel.my.id` (butuh DNS A ke 209.97.169.72 — lihat
bagian Deploy).

| Metode | Jalur | Auth | Keterangan |
|---|---|---|---|
| GET | `/` | — | Halaman dokumentasi |
| GET | `/api/health` | — | Cek hidup |
| POST | `/api/auth/register` | — | Daftar user |
| POST | `/api/auth/login` | — | Login → access + refresh |
| POST | `/api/auth/refresh` | — | Access + refresh baru (rotasi, lama dicabut) |
| POST | `/api/auth/logout` | — | Cabut refresh token (body `refresh_token`) |
| GET | `/api/me` | Bearer | Profil sendiri |
| GET | `/api/products` | — | List + `q`/`category`/`min_price`/`max_price`/`page`/`per_page` |
| GET | `/api/products/<id>` | — | Detail produk |
| POST | `/api/products` | Admin | Buat produk |
| PUT | `/api/products/<id>` | Admin | Ubah produk |
| DELETE | `/api/products/<id>` | Admin | Hapus produk |
| GET | `/api/cart` | Bearer | Keranjang saya |
| POST | `/api/cart` | Bearer | Tambah item |
| PUT | `/api/cart/<product_id>` | Bearer | Ubah qty |
| DELETE | `/api/cart/<product_id>` | Bearer | Hapus item |
| POST | `/api/checkout` | Bearer | Buat pesanan, kunci stok |
| GET | `/api/orders` | Bearer | Pesanan saya |
| GET | `/api/orders/<id>` | Bearer | Detail pesanan |
| POST | `/api/orders/<id>/pay-simulation` | Bearer | Bayar SIMULASI |
| POST | `/api/webhooks/payment-simulation` | `X-Webhook-Secret` | Webhook SIMULASI |
| GET | `/api/admin/orders` | Admin | Semua pesanan (`?status=`, `?page=&per_page=`) |
| PUT | `/api/admin/orders/<id>` | Admin | Ubah status |
| GET | `/api/admin/audit-logs` | Admin | Log aktivitas |

Transisi status admin yang diizinkan: `menunggu_bayar → dibatalkan`
(stok kembali), `dibayar → dikirim`, `dikirim → selesai`.

## Contoh curl

```bash
BASE=http://127.0.0.1:8002

# 1. Register + login
curl -s -X POST $BASE/api/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"user@toko.local","password":"UserKuat123","name":"User"}'
curl -s -X POST $BASE/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"user@toko.local","password":"UserKuat123"}'
# salin access_token -> TOKEN; admin login dengan akun seed-admin -> ADMIN_TOKEN

# 2. Buat produk (admin)
curl -s -X POST $BASE/api/products -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"sku":"KPI-001","name":"Kopi Arabika 250g","price":45000,"stock":10,"category":"minuman"}'

# 3. Cari produk (publik)
curl -s "$BASE/api/products?q=kopi&category=minuman&page=1&per_page=10"

# 4. Keranjang + checkout
curl -s -X POST $BASE/api/cart -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"product_id":1,"qty":2}'
curl -s -X POST $BASE/api/checkout -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{}'
# -> {"id":1,"status":"menunggu_bayar","total":90000,"payment":"SIMULASI",...}

# 5. Bayar SIMULASI (berhasil: stok tetap berkurang; gagal: stok kembali)
curl -s -X POST $BASE/api/orders/1/pay-simulation \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"result":"berhasil"}'

# 6. Webhook SIMULASI (butuh SIM_WEBHOOK_SECRET dari .env)
curl -s -X POST $BASE/api/webhooks/payment-simulation \
  -H "X-Webhook-Secret: $SIM_WEBHOOK_SECRET" -H 'Content-Type: application/json' \
  -d '{"order_id":1,"status":"dibayar"}'

# 7. Admin: ubah status + lihat audit log
curl -s -X PUT $BASE/api/admin/orders/1 -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"dikirim"}'
curl -s $BASE/api/admin/audit-logs -H "Authorization: Bearer $ADMIN_TOKEN"
```

## Struktur

```
tokoapi/            # package aplikasi
  __init__.py      # create_app() — config fail-secure, header, error handler
  models.py        # User, Product, CartItem, Order, OrderItem, AuditLog
  auth.py          # JWT (PyJWT) + decorator login/admin
  routes.py        # semua endpoint
  cli.py           # flask seed-admin (fail-secure, tanpa default)
  templates/docs.html  static/docs.css   # halaman dokumentasi
tests/test_api.py  # 42 tes unittest
wsgi.py            # entry Gunicorn
docs/              # design doc + plan (superpowers) + security review
```

## Deploy (preview, VPS)

`/opt/tokoapi`, Gunicorn `127.0.0.1:8002`, systemd `tokoapi`, Nginx
`tokoapi.meyzel.my.id`. **DNS A `tokoapi` → 209.97.169.72 kemungkinan
belum ada** — tambah di IDCloudHost, lalu `certbot --nginx -d
tokoapi.meyzel.my.id`. Sementara itu preview via `http://209.97.169.72:8002`
bila port dibuka, atau langsung `curl` di VPS.

## Skill yang dipakai

Lihat `docs/skills-used.md` — daftar skill + bukti pemakaian per skill.
