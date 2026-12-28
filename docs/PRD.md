# Artisec · Ikhtisar · Kebutuhan produk

> Ringkasan retrospektif ini disusun dari artefak produk yang sudah ada. “Sudah ada” berarti tersedia di repositori, bukan bukti penggunaan atau keberhasilan di produksi.

[Beranda](../README.md) · [Diagram](./DIAGRAM.md)

## Masalah dan pengguna

Pengembang dan peninjau memerlukan lokasi temuan, konteks dan saran perbaikan yang bisa ditelaah bersama.

## Tujuan dan ruang lingkup

Interpretasi laporan dari proyek sendiri dengan izin. Analisis statis tidak menggantikan peninjauan manual atau pengujian perilaku aplikasi.

## Kebutuhan fungsional

| Kebutuhan | Status | Bukti |
| --- | --- | --- |
| Sertakan lokasi dan saran perbaikan | Sudah ada | [Temuan](../src/Finding.php) |
| Pisahkan keyakinan dari dampak | Sudah ada | [Keyakinan](../src/Confidence.php) |
| Sediakan keluaran konsol, JSON, Markdown dan SARIF | Sudah ada | [Pelaporan](../src/Report/) |

## Alur utama

Peninjau membaca bukti, membedakan dampak dari keyakinan, lalu menyepakati perbaikan dengan pengembang. [Lihat diagram alur](./DIAGRAM.md#alur-pengguna).

## Kebutuhan nonfungsional dan batasan

- Perlakukan temuan sebagai bahan tinjauan, bukan bukti insiden.
- Jangan lampirkan kode privat tanpa izin.
