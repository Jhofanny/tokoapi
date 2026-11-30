# TokoAPI — Design (superpowers + elephant-goldfish)

Tanggal: 2026-11-30. Status: disetujui lewat tugas induk (spesifikasi lengkap
diterima dari parent agent; tidak ada pertanyaan terbuka yang mengubah bangunan).

## Intent dan why
REST API e-commerce tingkat lanjut (Flask + SQLite) sebagai proyek portofolio
ke-5 Jhofanny, untuk latihan pola API nyata: auth JWT, keranjang, checkout
dengan kunci stok, pembayaran simulasi + webhook simulasi, dan audit log.
Bukan toko sungguhan: tidak ada gateway pembayaran asli di mana pun.

## Goals
- Register/login JWT (access 15 mnt + refresh 7 hari), peran admin/user.
- Produk CRUD (admin) + list publik dengan search/filter/pagination.
- Keranjang, checkout (kunci stok, hitung total), bayar simulasi.
- Stok berkurang permanen HANYA bila bayar berhasil; gagal/kedaluwarsa
  stok dikembalikan. Semua perubahan stok+order dalam satu transaksi DB.
- Admin: kelola pesanan + audit log aktivitas.
- Rate limit login 5 gagal / 15 menit per (IP, email).
- README + contoh curl; halaman docs `/` (HTML statis, responsif).

## Non-goals / anti-goals
- Bukan live resmi, bukan masuk portofolio — preview saja.
- Tanpa gateway asli (QRIS/bank/e-wallet), tanpa pengiriman, tanpa
  upload gambar, tanpa email.
- Tanpa akun demo bawaan (temuan trailofbits: default credential).
- Tanpa refresh-token blacklist (access pendek; refresh 7 hari, rotate
  di endpoint refresh dengan menerbitkan access baru saja — dicatat
  sebagai batasan di README).

## Keputusan arsitektur
- Pola KasirKu dipakai ulang (ponytail: reuse): Flask + Flask-SQLAlchemy,
  `create_app(config)`, rate limit dict in-memory, hashing Werkzeug.
  Satu package `tokoapi/` (4 file kecil) + `tests/test_api.py` (unittest).
- JWT dibuat sendiri di atas PyJWT (±40 baris), bukan Flask-JWT-Extended:
  satu dependensi lebih sedikit untuk kebutuhan yang kecil.
- Stok dicadangkan saat checkout: `product.stock` langsung dikurangi dan
  qty dicatat di `OrderItem`; gagal/kedaluwarsa → kembalikan dalam
  transaksi yang sama dengan perubahan status order. Tidak ada kolom
  `reserved` terpisah — satu sumber kebenaran, lebih sedikit kode.
- Kedaluwarsa malas (lazy): order `menunggu_bayar` lewat 30 menit
  dianggap kedaluwarsa saat dibaca/dibayar (stok dikembalikan), tanpa
  scheduler/cron.
- Webhook simulasi `POST /api/webhooks/payment-simulation` memakai header
  `X-Webhook-Secret` vs env `SIM_WEBHOOK_SECRET`; bila env tidak di-set,
  webhook 503 (fail-secure). Endpoint `POST /api/orders/<id>/pay-simulation`
  adalah jalan pintas user-friendly yang memanggil logika internal sama.
- Secret fail-secure (trailofbits): `JWT_SECRET_KEY`/`SECRET_KEY` wajib
  dari env di production; bila tidak ada → `RuntimeError` saat start,
  tanpa fallback. Mode test memakai secret eksplisit dari config test.
- `app.run(debug=True)` tidak pernah dipakai; Gunicorn di VPS.
- Semua query parameterized via SQLAlchemy ORM; search `q` memakai
  `ilike` dengan parameter terikat (bukan string SQL).
- Audit log: tabel `AuditLog` (aktor, aksi, entitas, detail JSON, waktu);
  ditulis untuk aksi admin dan perubahan status order.

## Opsi yang dipertimbangkan (elephant-goldfish)
1. Stok: kolom `reserved` terpisah vs kurangi langsung saat checkout.
   Dipilih kurangi langsung — lebih sedikit state, satu transaksi.
   Risiko: laporan stok tercampur cadangan; diterima, status order
   menjelaskan selisihnya.
2. Pembayaran: endpoint pay langsung vs webhook saja. Dipilih keduanya
   (webhook = jalur "asli" simulasi, pay-simulation = pintasan uji).
3. Subdomain: `tokoapi.meyzel.my.id` vs `api.meyzel.my.id`.
   Dipilih `tokoapi.meyzel.my.id` — eksplisit, tidak bentrok bila nanti
   ada API lain; `api.` dicadangkan.

## Risiko / yang belum dicek
- DNS `tokoapi.meyzel.my.id` kemungkinan belum mengarah ke VPS
  (dicek saat deploy; user mungkin harus tambah A record).
- Playwright di VM ini tidak bisa menembus proxy egress untuk HTTPS;
  verifikasi visual docs dilakukan via server lokal/file lokal.
- Goldfish review penuh (subagent independen) tidak tersedia di
  kedalaman ini; self-review terhadap draft ini dilakukan sebagai
  aproksimasi dan dicatat jujur di laporan akhir.

## Ruling
- Superpowers "hard gate" design approval: tugas induk sudah berisi
  spesifikasi lengkap yang disetujui user lewat parent agent, jadi
  design doc ini ditulis dan langsung dieksekusi inline (bukan subagent
  per tugas) — biaya bila salah: arah sudah dikunci tugas, risiko rendah.
