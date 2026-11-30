# Rencana + verifikasi: poles docs TokoAPI + semua skill (2026-11-30)

Superpowers: rencana dulu, kerjakan, verifikasi berbasis bukti. Satu rencana ini
mencakup polish tampilan + audit keamanan + review spesifikasi + pengujian web.

## Rencana

1. **Poles** (`templates/docs.html`, `static/docs.css` saja): palet cerah,
   tipografi berani, kartu endpoint + badge metode, strip alur 5 langkah,
   animasi masuk bertahap, hover hanya di `@media (hover: hover)`.
   Isi dan urutan seksi tidak berubah; `app.py`/endpoint tidak disentuh.
2. **Keamanan** (subagent): audit claude-security + trailofbits-insecure-defaults,
   perbaiki yang jelas aman, laporkan sisanya untuk keputusan user.
3. **Spesifikasi** (subagent): review elephant-goldfish atas README + kode.
4. **Uji web** (webapp-testing + playwright-browser): audit + screenshot
   HP 390px/tablet/PC, 0 overflow, lalu deploy VPS + verifikasi live.

## Bukti verifikasi

- Unittest: 42/42 hijau (lokal, sebelum dan sesudah polish).
- Playwright audit lokal (server 127.0.0.1:8123): 0 console error, 0 failed
  request, 0 horizontal overflow di mobile/tablet/desktop; LCP 192–504 ms
  (good), CLS 0; a11y 0 pelanggaran setelah perbaikan kontras + `tabindex`
  pada `<pre>` (screenshot di `~/workspace/crosscheck-tokoapi-2026-11-30/`).
- Deploy: md5 `docs.html`/`docs.css` lokal = VPS
  (`a4d88d9b…`, `8bdeb41f…`); `systemctl is-active tokoapi` = active;
  live https://tokoapi.meyzel.my.id/ = 200, strip alur terkonfirmasi di HTML.
- Insiden: rsync pertama salah sasaran (file mendarat di `/opt/tokoapi/tokoapi/`
  bukan subdir templates/static) — terdeteksi lewat md5 yang tidak cocok,
  diperbaiki, file nyasar dihapus.

## Skill yang dipakai + bukti

- frontend-design / unslop / impeccable / better-ui / ponytail: file di atas;
  tanpa dependensi baru, tanpa JS, radius 24 = 8 + 16, shadow berlapis.
- webapp-testing + playwright-browser: audit + screenshot (di atas).
- claude-security + trailofbits-insecure-defaults: `docs/security-review-2.md`.
- elephant-goldfish: `docs/elephant-goldfish-review.md` (aproksimasi
  self-review — goldfish sejati tidak mungkin di depth ini; dinyatakan jujur
  di dokumen).
- superpowers: dokumen ini (rencana + ledger bukti).
