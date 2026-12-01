# TokoAPI

> **API toko, dari daftar sampai dibayar — lengkap dengan JWT, keranjang, dan stok yang tidak pernah bocor.**

REST API e-commerce dengan Flask + SQLite. Daftar, login, cari produk, isi keranjang, checkout, bayar — semua lewat HTTP request, semua dalam rupiah.

[![Live](https://img.shields.io/badge/live-tokoapi.meyzel.my.id-0f766e)](https://tokoapi.meyzel.my.id/)
[![Tests](https://img.shields.io/badge/tests-85%20passing-0f766e)](#tes)
[![Python](https://img.shields.io/badge/python-3.12-blue)](#jalankan-lokal)
[![Flask](https://img.shields.io/badge/flask-3.x-black)](#jalankan-lokal)

> ⚠️ **Pembayaran via Midtrans Sandbox** — tanpa uang sungguhan. Endpoint pay membuat transaksi Snap (`snap_token`); status akhir pesanan ditentukan webhook Midtrans yang terverifikasi signature-nya.

## Coba langsung

```bash
BASE=https://tokoapi.meyzel.my.id

# 1. Daftar & login
curl -s -X POST $BASE/api/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"user@toko.local","password":"UserKuat123","name":"User"}'
curl -s -X POST $BASE/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"user@toko.local","password":"UserKuat123"}'
# salin access_token -> TOKEN

# 2. Cari produk (publik, tanpa login)
curl -s "$BASE/api/products?q=kopi"

# 3. Keranjang + checkout
curl -s -X POST $BASE/api/cart -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"product_id":1,"qty":2}'
curl -s -X POST $BASE/api/checkout -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{}'
# -> {"id":1,"status":"menunggu_bayar","total":90000,...}

# 4. Bayar (Midtrans Sandbox)
curl -s -X POST $BASE/api/orders/1/pay \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
# -> {"snap_token":"...","redirect_url":"https://app.sandbox.midtrans.com/..."}
# Buka redirect_url / pakai snap_token di Snap.js, bayar dengan kartu tes
# Sandbox. Status "dibayar" masuk lewat webhook Midtrans.
```

Atau buka dokumentasi interaktifnya di **[tokoapi.meyzel.my.id](https://tokoapi.meyzel.my.id/)** — semua endpoint ada di sana.

## Alur

```mermaid
flowchart LR
    A[Daftar] --> B[Login · JWT]
    B --> C[Lihat Produk]
    C --> D[Keranjang]
    D --> E[Checkout · stok dikunci]
    E --> F[Bayar · Midtrans Snap]
    F --> G[Dibayar via webhook · stok berkurang]
```

## Fitur

| | |
|---|---|
| 🔐 **Auth JWT** | Access 15 menit + refresh 7 hari, peran `admin`/`user`. Refresh dirotasi dan bisa dicabut (`POST /api/auth/logout`); token curian yang dipakai ulang langsung mencabut semua token user. |
| 🛒 **Keranjang** | Tambah/ubah/hapus per user, terisolasi antar user, dicek stok. |
| 📦 **Checkout atomik** | Kunci stok 30 menit, hitung total, kosongkan keranjang — satu transaksi DB. Gagal bayar atau kedaluwarsa → stok kembali. |
| 💳 **Bayar Midtrans** | `POST /api/orders/<id>/pay` → `snap_token` (Snap Sandbox/Production) + webhook `POST /api/webhooks/midtrans` (verifikasi `signature_key` SHA512, cek `gross_amount`, idempotent). `settlement`/`capture` → `dibayar`; `cancel`/`deny`/`failure` → `gagal` + stok kembali; `expire` → `kedaluwarsa`. |
| 🛡️ **Keamanan** | Rate limit login per-IP *dan* per-email (lintas IP), password di-hash, validasi ketat, JWT secret env wajib (fail-secure), header keamanan + CSP, tanpa `debug`. |
| 👑 **Admin** | Kelola produk & pesanan, audit log semua aktivitas (`/api/admin/audit-logs`). |
| 🔍 **Produk** | Search, filter kategori & harga, pagination. |

## Endpoint

Base URL: `https://tokoapi.meyzel.my.id` (preview) · lokal: `http://127.0.0.1:8002`

| Metode | Jalur | Auth | Keterangan |
|---|---|---|---|
| GET | `/` | — | Halaman dokumentasi |
| GET | `/api/health` | — | Cek hidup |
| POST | `/api/auth/register` | — | Daftar user |
| POST | `/api/auth/login` | — | Login → access + refresh |
| POST | `/api/auth/refresh` | — | Token baru (rotasi, lama dicabut) |
| POST | `/api/auth/logout` | — | Cabut refresh token |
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
| POST | `/api/orders/<id>/pay` | Bearer | Buat transaksi Midtrans Snap → `snap_token` |
| POST | `/api/webhooks/midtrans` | — | Webhook Midtrans (`signature_key`) |
| GET | `/api/admin/orders` | Admin | Semua pesanan (`?status=`, `?page=&per_page=`) |
| PUT | `/api/admin/orders/<id>` | Admin | Ubah status |
| GET | `/api/admin/audit-logs` | Admin | Log aktivitas |

Transisi status admin: `menunggu_bayar → dibatalkan` (stok kembali) · `dibayar → dikirim` · `dikirim → selesai`.

## Jalankan lokal

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env   # isi JWT_SECRET_KEY, SECRET_KEY, SIM_WEBHOOK_SECRET,
                       # MIDTRANS_SERVER_KEY + MIDTRANS_CLIENT_KEY (dashboard Midtrans Sandbox)

ADMIN_EMAIL=admin@toko.local ADMIN_PASSWORD='YangKuat123' \
  ./venv/bin/flask --app wsgi seed-admin

./venv/bin/gunicorn -w 2 -b 127.0.0.1:8002 wsgi:app
# atau dev: ./venv/bin/flask --app wsgi run -p 8002
```

### Tes

```bash
./venv/bin/python -m unittest discover -s tests -v   # 85 tes
```

## Struktur

```
tokoapi/                 # package aplikasi
  __init__.py           # create_app() — config fail-secure, header, error handler
  models.py             # User, Product, CartItem, Order, OrderItem, AuditLog
  auth.py               # JWT (PyJWT) + decorator login/admin
  routes.py             # semua endpoint
  cli.py                # seed-admin + sweep-expired-orders
  templates/docs.html   # halaman dokumentasi
  static/docs.css
tests/test_api.py       # 85 tes unittest
wsgi.py                 # entry Gunicorn
docs/                   # design doc + security review + bukti skill
```

## Deploy

Preview di VPS: `/opt/tokoapi`, Gunicorn `127.0.0.1:8002`, systemd `tokoapi` + `tokoapi-sweep.timer` (menyapu pesanan kedaluwarsa tiap 15 menit), Nginx + Let's Encrypt di `tokoapi.meyzel.my.id`.

## Batasan yang diketahui

- Refresh token yang diterbitkan sebelum rotasi ditolak — login ulang sekali setelah deploy.
- Stok dicek dan dikunci dalam satu transaksi SQLite; dua checkout bersamaan untuk stok terakhir tidak dijamin urutannya sekuat database server.
- Register dengan email yang sudah terdaftar tetap menjawab 409, tapi pesannya generik agar tidak membocorkan keberadaan email.
- Tanpa akun demo bawaan — sengaja, akun default adalah temuan keamanan.

## Skill yang dipakai

Lihat [`docs/skills-used.md`](docs/skills-used.md) — daftar skill + bukti pemakaian per skill.
