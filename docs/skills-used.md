# Skill yang benar-benar dipakai — TokoAPI (2026-11-30)

Bukti per skill, bukan klaim. Yang tidak relevan untuk proyek ini
dicatat jujur sebagai tidak dipakai.

## Dipakai
- **superpowers** — design doc
  `docs/superpowers/specs/2026-11-30-tokoapi-design.md` + plan
  `docs/superpowers/plans/2026-11-30-tokoapi.md` (tujuan, non-goal,
  keputusan, Review Focus) + ledger `Ruling:` di keduanya; TDD
  RED (import error) → GREEN (42 tes).
- **claude-security** — `docs/security-review.md`: sweep + verifikasi
  tiap kandidat ke sink; 1 temuan MEDIUM diperbaiki + diverifikasi
  ulang (fail-open secret), sisanya dibantah dengan bukti.
- **trailofbits-insecure-defaults** — 6 kategori di-sweep dengan grep
  (`fallback secret`, `debug`, `shell/pickle`, `CORS *`, secret
  ter-commit); temuan fail-open di atas berasal dari sweep ini.
- **frontend-design** — halaman docs `/`: arah desain ditulis di
  CSS (dunia toko: aksen biru kasir + kuning harga, satu momen warna
  = label SIMULASI kuning), palet 4 nilai (#f2f7fc, #0069d9,
  #f5b301, #1c2733), satu keluarga sistem-ui.
- **unslop** — docs tanpa gradien/glow/emoji, sentence case, grid
  4px, satu aksen; copy "Pembayaran di API ini SIMULASI" ditulis
  sebagai fakta, bukan hype.
- **impeccable** — mode Operate untuk halaman docs (bukan Persuade):
  tabel endpoint + langkah mencoba; quality floor dicek — semua
  state ada (focus-visible), `prefers-reduced-motion` dihormati,
  tanpa klaim yang tak bisa dicek.
- **better-ui** — nilai eksak di `static/docs.css`: radius luar 24 =
  dalam 8 + padding 16; shadow berlapis
  `0 1px 2px rgb(0 0 0/.06), 0 8px 24px rgb(0 0 0/.08)`;
  hover hanya `@media (hover: hover)`; `border: 1px solid transparent`
  di bawah shadow.
- **webapp-testing** — `pw shot` 4 viewport + `pw audit` halaman
  docs lokal: 0 console error, 0 failed request, 0 overflow;
  screenshot mobile 390px + desktop diperiksa langsung
  (`/tmp/tokoapi-shots/`, `/tmp/tokoapi-audit/`).
- **playwright-browser** — CLI `pw.mjs` yang sama (shot/audit di
  atas); catatan lingkungan VM dipakai: `TMPDIR=$HOME/workspace/.tmp`.
- **elephant-goldfish** — 3 opsi arsitektur dipertimbangkan di design
  doc (stok reserved vs kurangi langsung, pay vs webhook, subdomain)
  dengan trade-off + pilihan; goldfish review penuh (subagent
  independen) TIDAK tersedia di kedalaman ini — dicatat jujur di
  design doc sebagai aproksimasi self-review.
- **ponytail** — reuse pola KasirKu (create_app, rate limit dict,
  ProxyFix); JWT sendiri di atas PyJWT, bukan Flask-JWT-Extended
  (hemat 1 dependensi); tanpa kolom `reserved` terpisah; yang
  di-skip: seed produk, blacklist refresh, cron kedaluwarsa —
  semuanya dicatat di README/design doc.
- **claude-code-setup** — analisis proyek lalu rekomendasi setara
  Muse (bukan file Claude Code): GitHub connector untuk repo,
  Playwright untuk cek UI, gen-test via unittest yang sudah ada,
  CI via GitHub Actions (catatan: Muse GitHub App tak bisa menulis
  `.github/workflows/` — user harus buat manual, seperti StockFlow).
  Tidak ada file `.claude/` dibuat (skill ini read-only soal itu).

## Tidak dipakai (jujur)
- Tidak ada skill lain yang relevan: proyek ini API + satu halaman
  docs; tidak ada CV (tech-resume/ats-cv-tailoring) atau urusan
  lain.

## Review 3 — perbaikan keamanan (2026-11-30)
- **superpowers** — plan
  `docs/superpowers/plans/2026-11-30-security-fixes-3.md` + ledger
  `Ruling:`; TDD RED (14 tes baru gagal) → GREEN (73 tes, 2x jalan).
- **claude-security** — review diff sendiri: tidak ada celah baru
  yang dimasukkan (rotasi atomik via claim, reuse detection, logout
  idempotent); laporan `docs/security-review-3.md`.
- **trailofbits-insecure-defaults** — sweep 6 kategori pada kode baru:
  tanpa fallback secret (env wajib, raise bila kosong), tanpa default
  credential, tanpa fail-open (rate limit default aman), tanpa weak
  crypto, tanpa CORS `*`, tanpa debug; config baru
  `RATE_LIMIT_LOGIN_PER_EMAIL` punya default aman (10) di
  `.env.example`.
- **webapp-testing + playwright-browser** — verifikasi live setelah
  deploy (curl end-to-end + `pw audit` halaman docs): docs tidak
  disentuh, tetap 200.
- **ponytail** — reuse pola yang ada (helper `_rate_limited` meniru
  `_login_allowed`, `_expire_if_needed` dipakai ulang sweeper);
  tanpa dependensi baru; SQLite yang sama, bukan Redis.
