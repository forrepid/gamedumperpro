// ----------------------------------------------------------------------------
// DumperPro Online - BC7 + BC6H (BPTC) blok cozucu modulu
//
// Kapsam: BC7 tum modlar (0-7; partition tablolari 2/3 alt-kume + P-bit +
// rotasyon + index secim), BC6H UF16/SF16 tum modlar (0-13; delta/transform
// + unquantize + half cikti). 4x4 piksel blok, 128-bit LSB-first bit akisi.
//
// Kaynak/teyit: Microsoft BC7/BC6H spesifikasyonu + bcdec.h (MIT, iOrange)
// ALGORITMA SEMANTIGI referansi (kod kopyalamasi yok; partition/agirlik
// tablolari Microsoft BC format spesifikasyonu sabitleridir, bcdec.h ile
// birebir eslestirildi - otomatik dokumun).
// ----------------------------------------------------------------------------

// --- tablolar ----------------------------------------------------------------

// BC7 iki-alt-kume partition tablosu (64 desen x 16 piksel; 128 = fix-up)
const BC7_PT2: number[][] = [
  [128, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 129],
  [128, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 129],
  [128, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 129],
  [128, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 129],
  [128, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 129],
  [128, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 129],
  [128, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 129],
  [128, 1, 129, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
  [128, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0, 1, 1, 1, 0],
  [128, 1, 129, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0],
  [128, 0, 129, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
  [128, 0, 0, 0, 1, 0, 0, 0, 129, 1, 0, 0, 1, 1, 1, 0],
  [128, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0, 1, 1, 0, 0],
  [128, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 129],
  [128, 0, 129, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0],
  [128, 0, 0, 0, 1, 0, 0, 0, 129, 0, 0, 0, 1, 1, 0, 0],
  [128, 1, 129, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0],
  [128, 0, 129, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0],
  [128, 0, 0, 1, 0, 1, 1, 1, 129, 1, 1, 0, 1, 0, 0, 0],
  [128, 0, 0, 0, 1, 1, 1, 1, 129, 1, 1, 1, 0, 0, 0, 0],
  [128, 1, 129, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0],
  [128, 0, 129, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0],
  [128, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 129],
  [128, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 129],
  [128, 1, 0, 1, 1, 0, 129, 0, 0, 1, 0, 1, 1, 0, 1, 0],
  [128, 0, 1, 1, 0, 0, 1, 1, 129, 1, 0, 0, 1, 1, 0, 0],
  [128, 0, 129, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0],
  [128, 1, 0, 1, 0, 1, 0, 1, 129, 0, 1, 0, 1, 0, 1, 0],
  [128, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 129],
  [128, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 129],
  [128, 1, 129, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0],
  [128, 0, 0, 1, 0, 0, 1, 1, 129, 1, 0, 0, 1, 0, 0, 0],
  [128, 0, 129, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0],
  [128, 0, 129, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0],
  [128, 1, 129, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0],
  [128, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 129],
  [128, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 129],
  [128, 0, 0, 0, 0, 1, 129, 0, 0, 1, 1, 0, 0, 0, 0, 0],
  [128, 1, 0, 0, 1, 1, 129, 0, 0, 1, 0, 0, 0, 0, 0, 0],
  [128, 0, 129, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0],
  [128, 0, 0, 0, 0, 0, 129, 0, 0, 1, 1, 1, 0, 0, 1, 0],
  [128, 0, 0, 0, 0, 1, 0, 0, 129, 1, 1, 0, 0, 1, 0, 0],
  [128, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 129],
  [128, 0, 1, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 129],
  [128, 1, 129, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0],
  [128, 0, 129, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0],
  [128, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 129],
  [128, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 129],
  [128, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 129],
  [128, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 129],
  [128, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 129],
  [128, 0, 129, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
  [128, 0, 129, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0],
  [128, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 129],
];

// BC7 uc-alt-kume partition tablosu (64 desen x 16 piksel; 128/129 = fix-up)
const BC7_PT3: number[][] = [
  [128, 0, 1, 129, 0, 0, 1, 1, 0, 2, 2, 1, 2, 2, 2, 130],
  [128, 0, 0, 129, 0, 0, 1, 1, 130, 2, 1, 1, 2, 2, 2, 1],
  [128, 0, 0, 0, 2, 0, 0, 1, 130, 2, 1, 1, 2, 2, 1, 129],
  [128, 2, 2, 130, 0, 0, 2, 2, 0, 0, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 129, 1, 2, 2, 1, 1, 2, 130],
  [128, 0, 1, 129, 0, 0, 1, 1, 0, 0, 2, 2, 0, 0, 2, 130],
  [128, 0, 2, 130, 0, 0, 2, 2, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 1, 1, 0, 0, 1, 1, 130, 2, 1, 1, 2, 2, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 129, 1, 1, 1, 2, 2, 2, 130],
  [128, 0, 0, 0, 1, 1, 1, 1, 129, 1, 1, 1, 2, 2, 2, 130],
  [128, 0, 0, 0, 1, 1, 129, 1, 2, 2, 2, 2, 2, 2, 2, 130],
  [128, 0, 1, 2, 0, 0, 129, 2, 0, 0, 1, 2, 0, 0, 1, 130],
  [128, 1, 1, 2, 0, 1, 129, 2, 0, 1, 1, 2, 0, 1, 1, 130],
  [128, 1, 2, 2, 0, 129, 2, 2, 0, 1, 2, 2, 0, 1, 2, 130],
  [128, 0, 1, 129, 0, 1, 1, 2, 1, 1, 2, 2, 1, 2, 2, 130],
  [128, 0, 1, 129, 2, 0, 0, 1, 130, 2, 0, 0, 2, 2, 2, 0],
  [128, 0, 0, 129, 0, 0, 1, 1, 0, 1, 1, 2, 1, 1, 2, 130],
  [128, 1, 1, 129, 0, 0, 1, 1, 130, 0, 0, 1, 2, 2, 0, 0],
  [128, 0, 0, 0, 1, 1, 2, 2, 129, 1, 2, 2, 1, 1, 2, 130],
  [128, 0, 2, 130, 0, 0, 2, 2, 0, 0, 2, 2, 1, 1, 1, 129],
  [128, 1, 1, 129, 0, 1, 1, 1, 0, 2, 2, 2, 0, 2, 2, 130],
  [128, 0, 0, 129, 0, 0, 0, 1, 130, 2, 2, 1, 2, 2, 2, 1],
  [128, 0, 0, 0, 0, 0, 129, 1, 0, 1, 2, 2, 0, 1, 2, 130],
  [128, 0, 0, 0, 1, 1, 0, 0, 130, 2, 129, 0, 2, 2, 1, 0],
  [128, 1, 2, 130, 0, 129, 2, 2, 0, 0, 1, 1, 0, 0, 0, 0],
  [128, 0, 1, 2, 0, 0, 1, 2, 129, 1, 2, 2, 2, 2, 2, 130],
  [128, 1, 1, 0, 1, 2, 130, 1, 129, 2, 2, 1, 0, 1, 1, 0],
  [128, 0, 0, 0, 0, 1, 129, 0, 1, 2, 130, 1, 1, 2, 2, 1],
  [128, 0, 2, 2, 1, 1, 0, 2, 129, 1, 0, 2, 0, 0, 2, 130],
  [128, 1, 1, 0, 0, 129, 1, 0, 2, 0, 0, 2, 2, 2, 2, 130],
  [128, 0, 1, 1, 0, 1, 2, 2, 0, 1, 130, 2, 0, 0, 1, 129],
  [128, 0, 0, 0, 2, 0, 0, 0, 130, 2, 1, 1, 2, 2, 2, 129],
  [128, 0, 0, 0, 0, 0, 0, 2, 129, 1, 2, 2, 1, 2, 2, 130],
  [128, 2, 2, 130, 0, 0, 2, 2, 0, 0, 1, 2, 0, 0, 1, 129],
  [128, 0, 1, 129, 0, 0, 1, 2, 0, 0, 2, 2, 0, 2, 2, 130],
  [128, 1, 2, 0, 0, 129, 2, 0, 0, 1, 130, 0, 0, 1, 2, 0],
  [128, 0, 0, 0, 1, 1, 129, 1, 2, 2, 130, 2, 0, 0, 0, 0],
  [128, 1, 2, 0, 1, 2, 0, 1, 130, 0, 129, 2, 0, 1, 2, 0],
  [128, 1, 2, 0, 2, 0, 1, 2, 129, 130, 0, 1, 0, 1, 2, 0],
  [128, 0, 1, 1, 2, 2, 0, 0, 1, 1, 130, 2, 0, 0, 1, 129],
  [128, 0, 1, 1, 1, 1, 130, 2, 2, 2, 0, 0, 0, 0, 1, 129],
  [128, 1, 0, 129, 0, 1, 0, 1, 2, 2, 2, 2, 2, 2, 2, 130],
  [128, 0, 0, 0, 0, 0, 0, 0, 130, 1, 2, 1, 2, 1, 2, 129],
  [128, 0, 2, 2, 1, 129, 2, 2, 0, 0, 2, 2, 1, 1, 2, 130],
  [128, 0, 2, 130, 0, 0, 1, 1, 0, 0, 2, 2, 0, 0, 1, 129],
  [128, 2, 2, 0, 1, 2, 130, 1, 0, 2, 2, 0, 1, 2, 2, 129],
  [128, 1, 0, 1, 2, 2, 130, 2, 2, 2, 2, 2, 0, 1, 0, 129],
  [128, 0, 0, 0, 2, 1, 2, 1, 130, 1, 2, 1, 2, 1, 2, 129],
  [128, 1, 0, 129, 0, 1, 0, 1, 0, 1, 0, 1, 2, 2, 2, 130],
  [128, 2, 2, 130, 0, 1, 1, 1, 0, 2, 2, 2, 0, 1, 1, 129],
  [128, 0, 0, 2, 1, 129, 1, 2, 0, 0, 0, 2, 1, 1, 1, 130],
  [128, 0, 0, 0, 2, 129, 1, 2, 2, 1, 1, 2, 2, 1, 1, 130],
  [128, 2, 2, 2, 0, 129, 1, 1, 0, 1, 1, 1, 0, 2, 2, 130],
  [128, 0, 0, 2, 1, 1, 1, 2, 129, 1, 1, 2, 0, 0, 0, 130],
  [128, 1, 1, 0, 0, 129, 1, 0, 0, 1, 1, 0, 2, 2, 2, 130],
  [128, 0, 0, 0, 0, 0, 0, 0, 2, 1, 129, 2, 2, 1, 1, 130],
  [128, 1, 1, 0, 0, 129, 1, 0, 2, 2, 2, 2, 2, 2, 2, 130],
  [128, 0, 2, 2, 0, 0, 1, 1, 0, 0, 129, 1, 0, 0, 2, 130],
  [128, 0, 2, 2, 1, 1, 2, 2, 129, 1, 2, 2, 0, 0, 2, 130],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 129, 1, 130],
  [128, 0, 0, 130, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 129],
  [128, 2, 2, 2, 1, 2, 2, 2, 0, 2, 2, 2, 129, 2, 2, 130],
  [128, 1, 0, 129, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 130],
  [128, 1, 1, 129, 2, 0, 1, 1, 130, 2, 0, 1, 2, 2, 2, 0],
];

// BC6H iki-bolge partition tablosu (32 desen x 16 piksel)
const BC6_PT: number[][] = [
  [128, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 129],
  [128, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 129],
  [128, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 129],
  [128, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 129],
  [128, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 129],
  [128, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 129],
  [128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 129],
  [128, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 129],
  [128, 1, 129, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
  [128, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0, 1, 1, 1, 0],
  [128, 1, 129, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0],
  [128, 0, 129, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
  [128, 0, 0, 0, 1, 0, 0, 0, 129, 1, 0, 0, 1, 1, 1, 0],
  [128, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0, 1, 1, 0, 0],
  [128, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 129],
  [128, 0, 129, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0],
  [128, 0, 0, 0, 1, 0, 0, 0, 129, 0, 0, 0, 1, 1, 0, 0],
  [128, 1, 129, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0],
  [128, 0, 129, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0],
  [128, 0, 0, 1, 0, 1, 1, 1, 129, 1, 1, 0, 1, 0, 0, 0],
  [128, 0, 0, 0, 1, 1, 1, 1, 129, 1, 1, 1, 0, 0, 0, 0],
  [128, 1, 129, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0],
  [128, 0, 129, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0],
];

// agirlik tablolari (64 tabanli kesirler)
const W2 = [0, 21, 43, 64];
const W3 = [0, 9, 18, 27, 37, 46, 55, 64];
const W4 = [0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64];

// BC7 mod parametreleri: [rgb hassasiyeti, alfa hassasiyeti] (MS spesifikasyonu)
const BC7_ABC: number[][] = [
  [4, 6, 5, 7, 5, 7, 7, 5],   // RGB
  [0, 0, 0, 0, 6, 8, 7, 5],   // Alpha
];
// P-bit'li modlar bitmask (mod 0,1,3,6,7)
const BC7_HAS_P = 203;

// BC6H mod hassasiyetleri [W, dR, dG, dB] x 14 mod
const BC6_ABC: number[][] = [
  [10, 7, 11, 11, 11, 9, 8, 8, 8, 6, 10, 11, 12, 16],
  [5, 6, 5, 4, 4, 5, 6, 5, 5, 6, 10, 9, 8, 4],
  [5, 6, 4, 5, 4, 5, 5, 6, 5, 6, 10, 9, 8, 4],
  [5, 6, 4, 4, 5, 5, 5, 5, 6, 6, 10, 9, 8, 4],
];

// BC6H mod switch dokumu (raw 5-bit deger -> mod + alan okuma sirasi;
// bcdec.h switch govdesinden otomatik cevirildi - bit sirasi birebir)
type Bc6Op = { c: string; i: number; n: number; s: number; r?: number };
const BC6_CASES: { raw: number; mode: number; part: boolean; ops: Bc6Op[] }[] = [
  { raw:0, mode:0, part:true, ops:[{c:'g',i:2,n:1,s:4}, {c:'b',i:2,n:1,s:4}, {c:'b',i:3,n:1,s:4}, {c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:5,s:0}, {c:'g',i:3,n:1,s:4}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:5,s:0}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:5,s:0}, {c:'b',i:3,n:1,s:3}] },
  { raw:1, mode:1, part:true, ops:[{c:'g',i:2,n:1,s:5}, {c:'g',i:3,n:1,s:4}, {c:'g',i:3,n:1,s:5}, {c:'r',i:0,n:7,s:0}, {c:'b',i:3,n:1,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:1,s:4}, {c:'g',i:0,n:7,s:0}, {c:'b',i:2,n:1,s:5}, {c:'b',i:3,n:1,s:2}, {c:'g',i:2,n:1,s:4}, {c:'b',i:0,n:7,s:0}, {c:'b',i:3,n:1,s:3}, {c:'b',i:3,n:1,s:5}, {c:'b',i:3,n:1,s:4}, {c:'r',i:1,n:6,s:0}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:6,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:6,s:0}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:6,s:0}, {c:'r',i:3,n:6,s:0}] },
  { raw:2, mode:2, part:true, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:5,s:0}, {c:'r',i:0,n:1,s:10}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:4,s:0}, {c:'g',i:0,n:1,s:10}, {c:'b',i:3,n:1,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:4,s:0}, {c:'b',i:0,n:1,s:10}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:5,s:0}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:5,s:0}, {c:'b',i:3,n:1,s:3}] },
  { raw:6, mode:3, part:true, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:4,s:0}, {c:'r',i:0,n:1,s:10}, {c:'g',i:3,n:1,s:4}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:5,s:0}, {c:'g',i:0,n:1,s:10}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:4,s:0}, {c:'b',i:0,n:1,s:10}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:4,s:0}, {c:'b',i:3,n:1,s:0}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:4,s:0}, {c:'g',i:2,n:1,s:4}, {c:'b',i:3,n:1,s:3}] },
  { raw:10, mode:4, part:true, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:4,s:0}, {c:'r',i:0,n:1,s:10}, {c:'b',i:2,n:1,s:4}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:4,s:0}, {c:'g',i:0,n:1,s:10}, {c:'b',i:3,n:1,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:5,s:0}, {c:'b',i:0,n:1,s:10}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:4,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:4,s:0}, {c:'b',i:3,n:1,s:4}, {c:'b',i:3,n:1,s:3}] },
  { raw:14, mode:5, part:true, ops:[{c:'r',i:0,n:9,s:0}, {c:'b',i:2,n:1,s:4}, {c:'g',i:0,n:9,s:0}, {c:'g',i:2,n:1,s:4}, {c:'b',i:0,n:9,s:0}, {c:'b',i:3,n:1,s:4}, {c:'r',i:1,n:5,s:0}, {c:'g',i:3,n:1,s:4}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:5,s:0}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:5,s:0}, {c:'b',i:3,n:1,s:3}] },
  { raw:18, mode:6, part:true, ops:[{c:'r',i:0,n:8,s:0}, {c:'g',i:3,n:1,s:4}, {c:'b',i:2,n:1,s:4}, {c:'g',i:0,n:8,s:0}, {c:'b',i:3,n:1,s:2}, {c:'g',i:2,n:1,s:4}, {c:'b',i:0,n:8,s:0}, {c:'b',i:3,n:1,s:3}, {c:'b',i:3,n:1,s:4}, {c:'r',i:1,n:6,s:0}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:6,s:0}, {c:'r',i:3,n:6,s:0}] },
  { raw:22, mode:7, part:true, ops:[{c:'r',i:0,n:8,s:0}, {c:'b',i:3,n:1,s:0}, {c:'b',i:2,n:1,s:4}, {c:'g',i:0,n:8,s:0}, {c:'g',i:2,n:1,s:5}, {c:'g',i:2,n:1,s:4}, {c:'b',i:0,n:8,s:0}, {c:'g',i:3,n:1,s:5}, {c:'b',i:3,n:1,s:4}, {c:'r',i:1,n:5,s:0}, {c:'g',i:3,n:1,s:4}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:6,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:5,s:0}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:5,s:0}, {c:'b',i:3,n:1,s:3}] },
  { raw:26, mode:8, part:true, ops:[{c:'r',i:0,n:8,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:1,s:4}, {c:'g',i:0,n:8,s:0}, {c:'b',i:2,n:1,s:5}, {c:'g',i:2,n:1,s:4}, {c:'b',i:0,n:8,s:0}, {c:'b',i:3,n:1,s:5}, {c:'b',i:3,n:1,s:4}, {c:'r',i:1,n:5,s:0}, {c:'g',i:3,n:1,s:4}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:5,s:0}, {c:'b',i:3,n:1,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:6,s:0}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:5,s:0}, {c:'b',i:3,n:1,s:2}, {c:'r',i:3,n:5,s:0}, {c:'b',i:3,n:1,s:3}] },
  { raw:30, mode:9, part:true, ops:[{c:'r',i:0,n:6,s:0}, {c:'g',i:3,n:1,s:4}, {c:'b',i:3,n:1,s:0}, {c:'b',i:3,n:1,s:1}, {c:'b',i:2,n:1,s:4}, {c:'g',i:0,n:6,s:0}, {c:'g',i:2,n:1,s:5}, {c:'b',i:2,n:1,s:5}, {c:'b',i:3,n:1,s:2}, {c:'g',i:2,n:1,s:4}, {c:'b',i:0,n:6,s:0}, {c:'g',i:3,n:1,s:5}, {c:'b',i:3,n:1,s:3}, {c:'b',i:3,n:1,s:5}, {c:'b',i:3,n:1,s:4}, {c:'r',i:1,n:6,s:0}, {c:'g',i:2,n:4,s:0}, {c:'g',i:1,n:6,s:0}, {c:'g',i:3,n:4,s:0}, {c:'b',i:1,n:6,s:0}, {c:'b',i:2,n:4,s:0}, {c:'r',i:2,n:6,s:0}, {c:'r',i:3,n:6,s:0}] },
  { raw:3, mode:10, part:false, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:10,s:0}, {c:'g',i:1,n:10,s:0}, {c:'b',i:1,n:10,s:0}] },
  { raw:7, mode:11, part:false, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:9,s:0}, {c:'r',i:0,n:1,s:10}, {c:'g',i:1,n:9,s:0}, {c:'g',i:0,n:1,s:10}, {c:'b',i:1,n:9,s:0}, {c:'b',i:0,n:1,s:10}] },
  { raw:11, mode:12, part:false, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:8,s:0}, {c:'r',i:0,n:2,s:10,r:1}, {c:'g',i:1,n:8,s:0}, {c:'g',i:0,n:2,s:10,r:1}, {c:'b',i:1,n:8,s:0}, {c:'b',i:0,n:2,s:10,r:1}] },
  { raw:15, mode:13, part:false, ops:[{c:'r',i:0,n:10,s:0}, {c:'g',i:0,n:10,s:0}, {c:'b',i:0,n:10,s:0}, {c:'r',i:1,n:4,s:0}, {c:'r',i:0,n:6,s:10,r:1}, {c:'g',i:1,n:4,s:0}, {c:'g',i:0,n:6,s:10,r:1}, {c:'b',i:1,n:4,s:0}, {c:'b',i:0,n:6,s:10,r:1}] }
];

// --- yardimcilar -------------------------------------------------------------

// 128-bit LSB-first bit okuyucu (bayt ici bit i = (b >> i) & 1, bayt sirasi artan)
class BitReader {
  private pos = 0;
  constructor(private d: Buffer, private off: number) {}
  bit(): number {
    const p = this.pos++;
    const byte = this.off + (p >> 3);
    if (byte >= this.d.length) return 0;
    return (this.d[byte] >> (p & 7)) & 1;
  }
  bits(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) v |= this.bit() << i;
    return v;
  }
  tell(): number {
    return this.pos;
  }
}

function interp(a: number, b: number, w: number[], idx: number): number {
  return (a * (64 - w[idx]) + b * w[idx] + 32) >> 6;
}

function extSign(val: number, bits: number): number {
  return (val << (32 - bits)) >> (32 - bits);
}

// --- BC7 ---------------------------------------------------------------------

export function decodeBc7Block(
  d: Buffer,
  off: number,
  rgba: Uint8Array,
  x0: number,
  y0: number,
  w: number,
): void {
  // guvenlik: blok disina tasma -> opak siyah
  if (off < 0 || off + 16 > d.length) {
    for (let i = 0; i < 4; i++)
      for (let j = 0; j < 4; j++) {
        const ix = x0 + j;
        const iy = y0 + i;
        if (ix < 0 || iy < 0 || ix >= w) continue;
        const o = (iy * w + ix) * 4;
        if (o < 0 || o + 3 >= rgba.length) continue;
        rgba[o] = 0;
        rgba[o + 1] = 0;
        rgba[o + 2] = 0;
        rgba[o + 3] = 255;
      }
    return;
  }

  const px = (x: number, y: number, r: number, g: number, b: number, a: number): void => {
    const ix = x0 + x;
    const iy = y0 + y;
    if (ix < 0 || iy < 0 || ix >= w) return;
    const o = (iy * w + ix) * 4;
    if (o < 0 || o + 3 >= rgba.length) return;
    rgba[o] = r;
    rgba[o + 1] = g;
    rgba[o + 2] = b;
    rgba[o + 3] = a;
  };

  const br = new BitReader(d, off);

  // mod: LSB-first sifirlari say (m sifir + bir 1 biti); 8 sifir -> rezerve
  let mode = 0;
  for (; mode < 8 && br.bit() === 0; mode++);
  if (mode >= 8) {
    for (let i = 0; i < 4; i++)
      for (let j = 0; j < 4; j++) px(j, i, 0, 0, 0, 0);
    return;
  }

  let partition = 0;
  let numPartitions = 1;
  let rotation = 0;
  let indexSelectionBit = 0;

  if (mode <= 3 || mode === 7) {
    numPartitions = mode === 0 || mode === 2 ? 3 : 2;
    partition = br.bits(mode === 0 ? 4 : 6);
  }
  const numEndpoints = numPartitions * 2;

  if (mode === 4 || mode === 5) {
    rotation = br.bits(2);
    if (mode === 4) indexSelectionBit = br.bit();
  }

  const endpoints: number[][] = [];
  for (let e = 0; e < numEndpoints; e++) endpoints.push([0, 0, 0, 0]);

  // RGB (kanal-basina endpoint sirasi: tum R'ler, sonra G, sonra B)
  for (let c = 0; c < 3; c++)
    for (let e = 0; e < numEndpoints; e++) endpoints[e][c] = br.bits(BC7_ABC[0][mode]);
  // Alfa (varsa)
  if (BC7_ABC[1][mode] > 0) {
    for (let e = 0; e < numEndpoints; e++) endpoints[e][3] = br.bits(BC7_ABC[1][mode]);
  }

  // P-bit isleme
  if (mode === 0 || mode === 1 || mode === 3 || mode === 6 || mode === 7) {
    for (let e = 0; e < numEndpoints; e++)
      for (let k = 0; k < 4; k++) endpoints[e][k] <<= 1;
    if (mode === 1) {
      const p0 = br.bit();
      const p1 = br.bit();
      for (let k = 0; k < 3; k++) {
        endpoints[0][k] |= p0;
        endpoints[1][k] |= p0;
        endpoints[2][k] |= p1;
        endpoints[3][k] |= p1;
      }
    } else if ((BC7_HAS_P >> mode) & 1) {
      for (let e = 0; e < numEndpoints; e++) {
        const p = br.bit();
        for (let k = 0; k < 4; k++) endpoints[e][k] |= p;
      }
    }
  }

  // 8-bit'e genisletme (MSB replikasyonu; bcdec ile ayni sirali islem)
  for (let e = 0; e < numEndpoints; e++) {
    let prec = BC7_ABC[0][mode] + ((BC7_HAS_P >> mode) & 1);
    for (let k = 0; k < 3; k++) {
      endpoints[e][k] = endpoints[e][k] << (8 - prec);
      endpoints[e][k] = endpoints[e][k] | (endpoints[e][k] >> prec);
    }
    prec = BC7_ABC[1][mode] + ((BC7_HAS_P >> mode) & 1);
    if (BC7_ABC[1][mode] > 0) {
      endpoints[e][3] = endpoints[e][3] << (8 - prec);
      endpoints[e][3] = endpoints[e][3] | (endpoints[e][3] >> prec);
    } else {
      endpoints[e][3] = 0xff;
    }
  }

  const indexBits = mode === 0 || mode === 1 ? 3 : mode === 6 ? 4 : 2;
  const indexBits2 = mode === 4 ? 3 : mode === 5 ? 2 : 0;
  const weights = indexBits === 2 ? W2 : indexBits === 3 ? W3 : W4;
  const weights2 = indexBits2 === 2 ? W2 : W3;

  const pt = numPartitions === 3 ? BC7_PT3 : BC7_PT2;
  const indices = new Uint8Array(16);

  // 1. pas: renk indeksleri (fix-up pikselde 1 bit az)
  for (let i = 0; i < 4; i++)
    for (let j = 0; j < 4; j++) {
      const ps = numPartitions === 1 ? (i | j ? 0 : 128) : pt[partition][i * 4 + j];
      let ib = indexBits;
      if (ps & 0x80) ib--;
      indices[i * 4 + j] = br.bits(ib);
    }

  // 2. pas: (mod 4/5) alfa indeksleri + interpolasyon + rotasyon
  for (let i = 0; i < 4; i++)
    for (let j = 0; j < 4; j++) {
      let ps = numPartitions === 1 ? (i | j ? 0 : 128) : pt[partition][i * 4 + j];
      ps &= 3;
      const index = indices[i * 4 + j];
      let r: number, g: number, b: number, a: number;
      if (indexBits2 === 0) {
        r = interp(endpoints[ps * 2][0], endpoints[ps * 2 + 1][0], weights, index);
        g = interp(endpoints[ps * 2][1], endpoints[ps * 2 + 1][1], weights, index);
        b = interp(endpoints[ps * 2][2], endpoints[ps * 2 + 1][2], weights, index);
        a = interp(endpoints[ps * 2][3], endpoints[ps * 2 + 1][3], weights, index);
      } else {
        const index2 = br.bits(i | j ? indexBits2 : indexBits2 - 1);
        if (indexSelectionBit === 0) {
          r = interp(endpoints[ps * 2][0], endpoints[ps * 2 + 1][0], weights, index);
          g = interp(endpoints[ps * 2][1], endpoints[ps * 2 + 1][1], weights, index);
          b = interp(endpoints[ps * 2][2], endpoints[ps * 2 + 1][2], weights, index);
          a = interp(endpoints[ps * 2][3], endpoints[ps * 2 + 1][3], weights2, index2);
        } else {
          r = interp(endpoints[ps * 2][0], endpoints[ps * 2 + 1][0], weights2, index2);
          g = interp(endpoints[ps * 2][1], endpoints[ps * 2 + 1][1], weights2, index2);
          b = interp(endpoints[ps * 2][2], endpoints[ps * 2 + 1][2], weights2, index2);
          a = interp(endpoints[ps * 2][3], endpoints[ps * 2 + 1][3], weights, index);
        }
      }
      if (rotation === 1) {
        const t = a;
        a = r;
        r = t;
      } else if (rotation === 2) {
        const t = a;
        a = g;
        g = t;
      } else if (rotation === 3) {
        const t = a;
        a = b;
        b = t;
      }
      px(j, i, r, g, b, a);
    }
}

// --- BC6H --------------------------------------------------------------------

export function decodeBc6hBlockFloat(
  d: Buffer,
  off: number,
  out: Float32Array,
  signed: boolean,
): boolean {
  if (off < 0 || off + 16 > d.length || out.length < 48) return false;
  const br = new BitReader(d, off);

  const r = [0, 0, 0, 0];
  const g = [0, 0, 0, 0];
  const b = [0, 0, 0, 0];

  const m2 = br.bits(2);
  let cs: { raw: number; mode: number; part: boolean; ops: Bc6Op[] } | undefined;
  if (m2 <= 1) {
    cs = BC6_CASES.find((c) => c.raw === m2);
  } else {
    const raw = m2 | (br.bits(3) << 2);
    cs = BC6_CASES.find((c) => c.raw === raw);
  }
  if (!cs) {
    // rezerve mod (10011/10111/11011/11111): sifir cikti
    for (let p = 0; p < 16; p++) {
      out[p * 3] = 0;
      out[p * 3 + 1] = 0;
      out[p * 3 + 2] = 0;
    }
    return true;
  }
  // alan okuma sirasi: bcdec.h switch govdesinin birebir dokumu
  for (const op of cs.ops) {
    const arr = op.c === 'r' ? r : op.c === 'g' ? g : b;
    if (op.n === 1) {
      arr[op.i] |= br.bit() << op.s;
    } else if (op.r) {
      // ters bit okuma (bcdec__bitstream_read_bits_r)
      let v = br.bits(op.n);
      let rev = 0;
      for (let k = 0; k < op.n; k++) {
        rev <<= 1;
        rev |= v & 1;
        v >>= 1;
      }
      arr[op.i] |= rev << op.s;
    } else {
      arr[op.i] |= br.bits(op.n) << op.s;
    }
  }
  let partition = 0;
  if (cs.part) partition = br.bits(5);
  return bc6Tail(br, cs.mode, partition, r, g, b, out, signed);
}

function bc6Tail(
  br: BitReader,
  mode: number,
  partition: number,
  r: number[],
  g: number[],
  b: number[],
  out: Float32Array,
  signed: boolean,
): boolean {
  const numPartitions = mode >= 10 ? 0 : 1;
  const end = (numPartitions + 1) * 2;
  const wBits = BC6_ABC[0][mode];

  if (signed) {
    r[0] = extSign(r[0], wBits);
    g[0] = extSign(g[0], wBits);
    b[0] = extSign(b[0], wBits);
  }

  if ((mode !== 9 && mode !== 10) || signed) {
    for (let i = 1; i < end; i++) {
      r[i] = extSign(r[i], BC6_ABC[1][mode]);
      g[i] = extSign(g[i], BC6_ABC[2][mode]);
      b[i] = extSign(b[i], BC6_ABC[3][mode]);
    }
  }

  if (mode !== 9 && mode !== 10) {
    for (let i = 1; i < end; i++) {
      r[i] = bc6TransformInv(r[i], r[0], wBits, signed);
      g[i] = bc6TransformInv(g[i], g[0], wBits, signed);
      b[i] = bc6TransformInv(b[i], b[0], wBits, signed);
    }
  }

  for (let i = 0; i < end; i++) {
    r[i] = bc6Unquantize(r[i], wBits, signed);
    g[i] = bc6Unquantize(g[i], wBits, signed);
    b[i] = bc6Unquantize(b[i], wBits, signed);
  }

  const weights = mode >= 10 ? W4 : W3;
  const halfs = new Uint16Array(48);
  for (let i = 0; i < 4; i++)
    for (let j = 0; j < 4; j++) {
      const ps = mode >= 10 ? (i | j ? 0 : 128) : BC6_PT[partition][i * 4 + j];
      let ib = mode >= 10 ? 4 : 3;
      if (ps & 0x80) ib--;
      const p = ps & 1;
      const index = br.bits(ib);
      const ep = p * 2;
      halfs[(i * 4 + j) * 3] = bc6FinishUnq(interp(r[ep], r[ep + 1], weights, index), signed);
      halfs[(i * 4 + j) * 3 + 1] = bc6FinishUnq(interp(g[ep], g[ep + 1], weights, index), signed);
      halfs[(i * 4 + j) * 3 + 2] = bc6FinishUnq(interp(b[ep], b[ep + 1], weights, index), signed);
    }
  for (let p = 0; p < 16; p++) {
    out[p * 3] = halfToFloat(halfs[p * 3]);
    out[p * 3 + 1] = halfToFloat(halfs[p * 3 + 1]);
    out[p * 3 + 2] = halfToFloat(halfs[p * 3 + 2]);
  }
  return true;
}

function bc6TransformInv(val: number, a0: number, bits: number, signed: boolean): number {
  val = (val + a0) & ((1 << bits) - 1);
  if (signed) val = extSign(val, bits);
  return val;
}

function bc6Unquantize(val: number, bits: number, signed: boolean): number {
  let unq = 0;
  if (!signed) {
    if (bits >= 15) {
      unq = val;
    } else if (val === 0) {
      unq = 0;
    } else if (val === (1 << bits) - 1) {
      unq = 0xffff;
    } else {
      unq = ((val << 16) + 0x8000) >> bits;
    }
  } else {
    if (bits >= 16) {
      unq = val;
    } else {
      let s = 0;
      if (val < 0) {
        s = 1;
        val = -val;
      }
      if (val === 0) {
        unq = 0;
      } else if (val >= (1 << (bits - 1)) - 1) {
        unq = 0x7fff;
      } else {
        unq = ((val << 15) + 0x4000) >> (bits - 1);
      }
      if (s) unq = -unq;
    }
  }
  return unq;
}

function bc6FinishUnq(val: number, signed: boolean): number {
  if (!signed) return (val * 31) >> 6;
  let v = val < 0 ? -((-val * 31) >> 5) : (val * 31) >> 5;
  let s = 0;
  if (v < 0) {
    s = 0x8000;
    v = -v;
  }
  return (s | v) & 0xffff;
}

// IEEE half -> float (rygorous hizli yontemi; bcdec.h ile ayni semantik)
export function halfToFloat(half: number): number {
  const buf = new ArrayBuffer(4);
  const u32 = new Uint32Array(buf);
  const f32 = new Float32Array(buf);
  u32[0] = (113 << 23) >>> 0;
  const magic = f32[0];
  const shiftedExp = (0x7c00 << 13) >>> 0;
  let o = ((half & 0x7fff) << 13) >>> 0;
  const exp = shiftedExp & o;
  o = (o + ((127 - 15) << 23)) >>> 0;
  if (exp === shiftedExp) {
    o = (o + ((128 - 16) << 23)) >>> 0;
  } else if (exp === 0) {
    o = (o + (1 << 23)) >>> 0;
    u32[0] = o;
    f32[0] = f32[0] - magic; // yeniden normalizasyon (float uzayinda)
    o = u32[0];
  }
  o = (o | ((half & 0x8000) << 16)) >>> 0;
  u32[0] = o;
  return f32[0];
}

// BC6H -> RGBA8: LDR kepenk politikasi (0..1 disi degerler kepenklenir)
export function decodeBc6hBlock(
  d: Buffer,
  off: number,
  rgba: Uint8Array,
  x0: number,
  y0: number,
  w: number,
  signed: boolean,
): void {
  const fl = new Float32Array(48);
  if (!decodeBc6hBlockFloat(d, off, fl, signed)) {
    for (let i = 0; i < 4; i++)
      for (let j = 0; j < 4; j++) {
        const ix = x0 + j;
        const iy = y0 + i;
        if (ix >= 0 && iy >= 0 && ix < w) {
          const o = (iy * w + ix) * 4;
          if (o >= 0 && o + 3 < rgba.length) {
            rgba[o] = 0;
            rgba[o + 1] = 0;
            rgba[o + 2] = 0;
            rgba[o + 3] = 255;
          }
        }
      }
    return;
  }
  for (let i = 0; i < 4; i++)
    for (let j = 0; j < 4; j++) {
      const ix = x0 + j;
      const iy = y0 + i;
      if (ix < 0 || iy < 0 || ix >= w) continue;
      const o = (iy * w + ix) * 4;
      if (o < 0 || o + 3 >= rgba.length) continue;
      const p = (i * 4 + j) * 3;
      const q = (v: number): number => {
        const c = v < 0 ? 0 : v > 1 ? 1 : v;
        return Math.round(c * 255);
      };
      rgba[o] = q(fl[p]);
      rgba[o + 1] = q(fl[p + 1]);
      rgba[o + 2] = q(fl[p + 2]);
      rgba[o + 3] = 255;
    }
}
