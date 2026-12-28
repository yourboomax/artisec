# Artisec · Ikhtisar · Diagram sistem

[Beranda](../README.md) · [PRD](./PRD.md)

## Arsitektur sistem

Rujukan implementasi: [Temuan](../src/Finding.php) · [Keyakinan](../src/Confidence.php).

```mermaid
flowchart TD
    A[Hasil analisis] --> F[Temuan]
    F --> C[Keyakinan]
    F --> S[Dampak]
    C --> R[Laporan]
    S --> R
```

## Alur pengguna

Peninjau membaca bukti, membedakan dampak dari keyakinan, lalu menyepakati perbaikan dengan pengembang.

```mermaid
flowchart TD
    N0[Baca hasil] --> N1[Periksa konteks] --> N2[Prioritaskan perbaikan] --> N3[Tinjau perubahan]
```

## Struktur data



```mermaid
flowchart TD
    A[Temuan] --> A0[Lokasi]
    A[Temuan] --> A1[Keparahan]
    A[Temuan] --> A2[Keyakinan]
    A[Temuan] --> A3[Perbaikan]
```

Tidak ada skema relasional yang dibuktikan untuk alur ini. Bentuk laporan merujuk [Finding](../src/Finding.php) dan [reporter](../src/Report/).
