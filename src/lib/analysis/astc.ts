// ----------------------------------------------------------------------------
// DumperPro Online - ASTC (LDR) blok cozucu modulu
//
// Kapsam: 128-bit LSB-first blok; void-extent (LDR uniform renk; HDR -> gri);
// tum LDR CEM'ler (0,1,4,5,6,8,9,10,12,13) tam cozum; HDR CEM'ler (2,3,7,11,
// 14,15) gri kepenk + not; partition hash (1-4 bolme), dual-plane, agirlik
// grid infill (bilinear), ISE trit/quint kod cozumu, blok mod tablosu.
//
// Kaynak/teyit: Khronos ASTC spesifikasyonu + Arm astc-encoder
// (Apache-2.0, ARM-software) ALGORITMA SEMANTIGI referansi (kod kopyalamasi
// yok; tablolar - trits/quints_of_integer, weight quant transfer, color
// unquant, quant_mode_table - upstream kaynaklardan programatik dokuldu ve
// Microsoft/Khronos spesifikasyon sabitleri olarak kullanildi).
// ----------------------------------------------------------------------------

// --- tablolar ----------------------------------------------------------------

// trit paket cozumu: 8-bit grup -> 5 trit degeri (0-2)
const TRITS: number[][] = [
  [0, 0, 0, 0, 0],
  [1, 0, 0, 0, 0],
  [2, 0, 0, 0, 0],
  [0, 0, 2, 0, 0],
  [0, 1, 0, 0, 0],
  [1, 1, 0, 0, 0],
  [2, 1, 0, 0, 0],
  [1, 0, 2, 0, 0],
  [0, 2, 0, 0, 0],
  [1, 2, 0, 0, 0],
  [2, 2, 0, 0, 0],
  [2, 0, 2, 0, 0],
  [0, 2, 2, 0, 0],
  [1, 2, 2, 0, 0],
  [2, 2, 2, 0, 0],
  [2, 0, 2, 0, 0],
  [0, 0, 1, 0, 0],
  [1, 0, 1, 0, 0],
  [2, 0, 1, 0, 0],
  [0, 1, 2, 0, 0],
  [0, 1, 1, 0, 0],
  [1, 1, 1, 0, 0],
  [2, 1, 1, 0, 0],
  [1, 1, 2, 0, 0],
  [0, 2, 1, 0, 0],
  [1, 2, 1, 0, 0],
  [2, 2, 1, 0, 0],
  [2, 1, 2, 0, 0],
  [0, 0, 0, 2, 2],
  [1, 0, 0, 2, 2],
  [2, 0, 0, 2, 2],
  [0, 0, 2, 2, 2],
  [0, 0, 0, 1, 0],
  [1, 0, 0, 1, 0],
  [2, 0, 0, 1, 0],
  [0, 0, 2, 1, 0],
  [0, 1, 0, 1, 0],
  [1, 1, 0, 1, 0],
  [2, 1, 0, 1, 0],
  [1, 0, 2, 1, 0],
  [0, 2, 0, 1, 0],
  [1, 2, 0, 1, 0],
  [2, 2, 0, 1, 0],
  [2, 0, 2, 1, 0],
  [0, 2, 2, 1, 0],
  [1, 2, 2, 1, 0],
  [2, 2, 2, 1, 0],
  [2, 0, 2, 1, 0],
  [0, 0, 1, 1, 0],
  [1, 0, 1, 1, 0],
  [2, 0, 1, 1, 0],
  [0, 1, 2, 1, 0],
  [0, 1, 1, 1, 0],
  [1, 1, 1, 1, 0],
  [2, 1, 1, 1, 0],
  [1, 1, 2, 1, 0],
  [0, 2, 1, 1, 0],
  [1, 2, 1, 1, 0],
  [2, 2, 1, 1, 0],
  [2, 1, 2, 1, 0],
  [0, 1, 0, 2, 2],
  [1, 1, 0, 2, 2],
  [2, 1, 0, 2, 2],
  [1, 0, 2, 2, 2],
  [0, 0, 0, 2, 0],
  [1, 0, 0, 2, 0],
  [2, 0, 0, 2, 0],
  [0, 0, 2, 2, 0],
  [0, 1, 0, 2, 0],
  [1, 1, 0, 2, 0],
  [2, 1, 0, 2, 0],
  [1, 0, 2, 2, 0],
  [0, 2, 0, 2, 0],
  [1, 2, 0, 2, 0],
  [2, 2, 0, 2, 0],
  [2, 0, 2, 2, 0],
  [0, 2, 2, 2, 0],
  [1, 2, 2, 2, 0],
  [2, 2, 2, 2, 0],
  [2, 0, 2, 2, 0],
  [0, 0, 1, 2, 0],
  [1, 0, 1, 2, 0],
  [2, 0, 1, 2, 0],
  [0, 1, 2, 2, 0],
  [0, 1, 1, 2, 0],
  [1, 1, 1, 2, 0],
  [2, 1, 1, 2, 0],
  [1, 1, 2, 2, 0],
  [0, 2, 1, 2, 0],
  [1, 2, 1, 2, 0],
  [2, 2, 1, 2, 0],
  [2, 1, 2, 2, 0],
  [0, 2, 0, 2, 2],
  [1, 2, 0, 2, 2],
  [2, 2, 0, 2, 2],
  [2, 0, 2, 2, 2],
  [0, 0, 0, 0, 2],
  [1, 0, 0, 0, 2],
  [2, 0, 0, 0, 2],
  [0, 0, 2, 0, 2],
  [0, 1, 0, 0, 2],
  [1, 1, 0, 0, 2],
  [2, 1, 0, 0, 2],
  [1, 0, 2, 0, 2],
  [0, 2, 0, 0, 2],
  [1, 2, 0, 0, 2],
  [2, 2, 0, 0, 2],
  [2, 0, 2, 0, 2],
  [0, 2, 2, 0, 2],
  [1, 2, 2, 0, 2],
  [2, 2, 2, 0, 2],
  [2, 0, 2, 0, 2],
  [0, 0, 1, 0, 2],
  [1, 0, 1, 0, 2],
  [2, 0, 1, 0, 2],
  [0, 1, 2, 0, 2],
  [0, 1, 1, 0, 2],
  [1, 1, 1, 0, 2],
  [2, 1, 1, 0, 2],
  [1, 1, 2, 0, 2],
  [0, 2, 1, 0, 2],
  [1, 2, 1, 0, 2],
  [2, 2, 1, 0, 2],
  [2, 1, 2, 0, 2],
  [0, 2, 2, 2, 2],
  [1, 2, 2, 2, 2],
  [2, 2, 2, 2, 2],
  [2, 0, 2, 2, 2],
  [0, 0, 0, 0, 1],
  [1, 0, 0, 0, 1],
  [2, 0, 0, 0, 1],
  [0, 0, 2, 0, 1],
  [0, 1, 0, 0, 1],
  [1, 1, 0, 0, 1],
  [2, 1, 0, 0, 1],
  [1, 0, 2, 0, 1],
  [0, 2, 0, 0, 1],
  [1, 2, 0, 0, 1],
  [2, 2, 0, 0, 1],
  [2, 0, 2, 0, 1],
  [0, 2, 2, 0, 1],
  [1, 2, 2, 0, 1],
  [2, 2, 2, 0, 1],
  [2, 0, 2, 0, 1],
  [0, 0, 1, 0, 1],
  [1, 0, 1, 0, 1],
  [2, 0, 1, 0, 1],
  [0, 1, 2, 0, 1],
  [0, 1, 1, 0, 1],
  [1, 1, 1, 0, 1],
  [2, 1, 1, 0, 1],
  [1, 1, 2, 0, 1],
  [0, 2, 1, 0, 1],
  [1, 2, 1, 0, 1],
  [2, 2, 1, 0, 1],
  [2, 1, 2, 0, 1],
  [0, 0, 1, 2, 2],
  [1, 0, 1, 2, 2],
  [2, 0, 1, 2, 2],
  [0, 1, 2, 2, 2],
  [0, 0, 0, 1, 1],
  [1, 0, 0, 1, 1],
  [2, 0, 0, 1, 1],
  [0, 0, 2, 1, 1],
  [0, 1, 0, 1, 1],
  [1, 1, 0, 1, 1],
  [2, 1, 0, 1, 1],
  [1, 0, 2, 1, 1],
  [0, 2, 0, 1, 1],
  [1, 2, 0, 1, 1],
  [2, 2, 0, 1, 1],
  [2, 0, 2, 1, 1],
  [0, 2, 2, 1, 1],
  [1, 2, 2, 1, 1],
  [2, 2, 2, 1, 1],
  [2, 0, 2, 1, 1],
  [0, 0, 1, 1, 1],
  [1, 0, 1, 1, 1],
  [2, 0, 1, 1, 1],
  [0, 1, 2, 1, 1],
  [0, 1, 1, 1, 1],
  [1, 1, 1, 1, 1],
  [2, 1, 1, 1, 1],
  [1, 1, 2, 1, 1],
  [0, 2, 1, 1, 1],
  [1, 2, 1, 1, 1],
  [2, 2, 1, 1, 1],
  [2, 1, 2, 1, 1],
  [0, 1, 1, 2, 2],
  [1, 1, 1, 2, 2],
  [2, 1, 1, 2, 2],
  [1, 1, 2, 2, 2],
  [0, 0, 0, 2, 1],
  [1, 0, 0, 2, 1],
  [2, 0, 0, 2, 1],
  [0, 0, 2, 2, 1],
  [0, 1, 0, 2, 1],
  [1, 1, 0, 2, 1],
  [2, 1, 0, 2, 1],
  [1, 0, 2, 2, 1],
  [0, 2, 0, 2, 1],
  [1, 2, 0, 2, 1],
  [2, 2, 0, 2, 1],
  [2, 0, 2, 2, 1],
  [0, 2, 2, 2, 1],
  [1, 2, 2, 2, 1],
  [2, 2, 2, 2, 1],
  [2, 0, 2, 2, 1],
  [0, 0, 1, 2, 1],
  [1, 0, 1, 2, 1],
  [2, 0, 1, 2, 1],
  [0, 1, 2, 2, 1],
  [0, 1, 1, 2, 1],
  [1, 1, 1, 2, 1],
  [2, 1, 1, 2, 1],
  [1, 1, 2, 2, 1],
  [0, 2, 1, 2, 1],
  [1, 2, 1, 2, 1],
  [2, 2, 1, 2, 1],
  [2, 1, 2, 2, 1],
  [0, 2, 1, 2, 2],
  [1, 2, 1, 2, 2],
  [2, 2, 1, 2, 2],
  [2, 1, 2, 2, 2],
  [0, 0, 0, 1, 2],
  [1, 0, 0, 1, 2],
  [2, 0, 0, 1, 2],
  [0, 0, 2, 1, 2],
  [0, 1, 0, 1, 2],
  [1, 1, 0, 1, 2],
  [2, 1, 0, 1, 2],
  [1, 0, 2, 1, 2],
  [0, 2, 0, 1, 2],
  [1, 2, 0, 1, 2],
  [2, 2, 0, 1, 2],
  [2, 0, 2, 1, 2],
  [0, 2, 2, 1, 2],
  [1, 2, 2, 1, 2],
  [2, 2, 2, 1, 2],
  [2, 0, 2, 1, 2],
  [0, 0, 1, 1, 2],
  [1, 0, 1, 1, 2],
  [2, 0, 1, 1, 2],
  [0, 1, 2, 1, 2],
  [0, 1, 1, 1, 2],
  [1, 1, 1, 1, 2],
  [2, 1, 1, 1, 2],
  [1, 1, 2, 1, 2],
  [0, 2, 1, 1, 2],
  [1, 2, 1, 1, 2],
  [2, 2, 1, 1, 2],
  [2, 1, 2, 1, 2],
  [0, 2, 2, 2, 2],
  [1, 2, 2, 2, 2],
  [2, 2, 2, 2, 2],
  [2, 1, 2, 2, 2],
];

// quint paket cozumu: 7-bit grup -> 3 quint degeri (0-4)
const QUINTS: number[][] = [
  [0, 0, 0],
  [1, 0, 0],
  [2, 0, 0],
  [3, 0, 0],
  [4, 0, 0],
  [0, 4, 0],
  [4, 4, 0],
  [4, 4, 4],
  [0, 1, 0],
  [1, 1, 0],
  [2, 1, 0],
  [3, 1, 0],
  [4, 1, 0],
  [1, 4, 0],
  [4, 4, 1],
  [4, 4, 4],
  [0, 2, 0],
  [1, 2, 0],
  [2, 2, 0],
  [3, 2, 0],
  [4, 2, 0],
  [2, 4, 0],
  [4, 4, 2],
  [4, 4, 4],
  [0, 3, 0],
  [1, 3, 0],
  [2, 3, 0],
  [3, 3, 0],
  [4, 3, 0],
  [3, 4, 0],
  [4, 4, 3],
  [4, 4, 4],
  [0, 0, 1],
  [1, 0, 1],
  [2, 0, 1],
  [3, 0, 1],
  [4, 0, 1],
  [0, 4, 1],
  [4, 0, 4],
  [0, 4, 4],
  [0, 1, 1],
  [1, 1, 1],
  [2, 1, 1],
  [3, 1, 1],
  [4, 1, 1],
  [1, 4, 1],
  [4, 1, 4],
  [1, 4, 4],
  [0, 2, 1],
  [1, 2, 1],
  [2, 2, 1],
  [3, 2, 1],
  [4, 2, 1],
  [2, 4, 1],
  [4, 2, 4],
  [2, 4, 4],
  [0, 3, 1],
  [1, 3, 1],
  [2, 3, 1],
  [3, 3, 1],
  [4, 3, 1],
  [3, 4, 1],
  [4, 3, 4],
  [3, 4, 4],
  [0, 0, 2],
  [1, 0, 2],
  [2, 0, 2],
  [3, 0, 2],
  [4, 0, 2],
  [0, 4, 2],
  [2, 0, 4],
  [3, 0, 4],
  [0, 1, 2],
  [1, 1, 2],
  [2, 1, 2],
  [3, 1, 2],
  [4, 1, 2],
  [1, 4, 2],
  [2, 1, 4],
  [3, 1, 4],
  [0, 2, 2],
  [1, 2, 2],
  [2, 2, 2],
  [3, 2, 2],
  [4, 2, 2],
  [2, 4, 2],
  [2, 2, 4],
  [3, 2, 4],
  [0, 3, 2],
  [1, 3, 2],
  [2, 3, 2],
  [3, 3, 2],
  [4, 3, 2],
  [3, 4, 2],
  [2, 3, 4],
  [3, 3, 4],
  [0, 0, 3],
  [1, 0, 3],
  [2, 0, 3],
  [3, 0, 3],
  [4, 0, 3],
  [0, 4, 3],
  [0, 0, 4],
  [1, 0, 4],
  [0, 1, 3],
  [1, 1, 3],
  [2, 1, 3],
  [3, 1, 3],
  [4, 1, 3],
  [1, 4, 3],
  [0, 1, 4],
  [1, 1, 4],
  [0, 2, 3],
  [1, 2, 3],
  [2, 2, 3],
  [3, 2, 3],
  [4, 2, 3],
  [2, 4, 3],
  [0, 2, 4],
  [1, 2, 4],
  [0, 3, 3],
  [1, 3, 3],
  [2, 3, 3],
  [3, 3, 3],
  [4, 3, 3],
  [3, 4, 3],
  [0, 3, 4],
  [1, 3, 4],
];

// agirlik quant cozumu: 12 seviye x 32 karisik deger -> 0-64 olcek
const WQ_UNQUANT: number[][] = [
  [0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 32, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 21, 43, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 16, 32, 48, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 64, 12, 52, 25, 39, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 9, 18, 27, 37, 46, 55, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 64, 7, 57, 14, 50, 21, 43, 28, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 64, 17, 47, 5, 59, 23, 41, 11, 53, 28, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 4, 8, 12, 17, 21, 25, 29, 35, 39, 43, 47, 52, 56, 60, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 64, 16, 48, 3, 61, 19, 45, 6, 58, 23, 41, 9, 55, 26, 38, 13, 51, 29, 35, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 64, 8, 56, 16, 48, 24, 40, 2, 62, 11, 53, 19, 45, 27, 37, 5, 59, 13, 51, 22, 42, 30, 34, 0, 0, 0, 0, 0, 0, 0, 0],
  [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64],
];

// renk quant seviye secimi: [renk tamsayi sayisi / 2][renk bit sayisi] -> seviye
const QMODE: number[][] = [
  [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
  [-1, -1, 0, 0, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, 0, 0, 0, 1, 2, 2, 3, 4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15, 16, 17, 17, 18, 19, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 4, 4, 4, 5, 5, 5, 6, 6, 7, 7, 7, 8, 8, 8, 9, 9, 10, 10, 10, 11, 11, 11, 12, 12, 13, 13, 13, 14, 14, 14, 15, 15, 16, 16, 16, 17, 17, 17, 18, 18, 19, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 19, 19, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 15, 15, 15, 15, 16, 16, 16, 16, 16, 17, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20],
  [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 14, 15, 15, 15, 15, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 19, 19],
  [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 9, 9, 9, 9, 9, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 12, 12, 12, 12, 12, 13, 13, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 14, 15, 15, 15, 15, 15, 16, 16, 16, 16, 16, 16, 16, 17, 17],
];

// renk karisik quant -> unquant (0-255); QUANT_6'dan itibaren 17 dizi
const COLOR_UNQUANT: number[][] = [
// q6 (6 seviye)
  [0, 255, 51, 204, 102, 153],
// q8 (8 seviye)
  [0, 36, 73, 109, 146, 182, 219, 255],
// q10 (10 seviye)
  [0, 255, 28, 227, 56, 199, 84, 171, 113, 142],
// q12 (12 seviye)
  [0, 255, 69, 186, 23, 232, 92, 163, 46, 209, 116, 139],
// q16 (16 seviye)
  [0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255],
// q20 (20 seviye)
  [0, 255, 67, 188, 13, 242, 80, 175, 27, 228, 94, 161, 40, 215, 107, 148, 54, 201, 121, 134],
// q24 (24 seviye)
  [0, 255, 33, 222, 66, 189, 99, 156, 11, 244, 44, 211, 77, 178, 110, 145, 22, 233, 55, 200, 88, 167, 121, 134],
// q32 (32 seviye)
  [0, 8, 16, 24, 33, 41, 49, 57, 66, 74, 82, 90, 99, 107, 115, 123, 132, 140, 148, 156, 165, 173, 181, 189, 198, 206, 214, 222, 231, 239, 247, 255],
// q40 (40 seviye)
  [0, 255, 32, 223, 65, 190, 97, 158, 6, 249, 39, 216, 71, 184, 104, 151, 13, 242, 45, 210, 78, 177, 110, 145, 19, 236, 52, 203, 84, 171, 117, 138, 26, 229, 58, 197, 91, 164, 123, 132],
// q48 (48 seviye)
  [0, 255, 16, 239, 32, 223, 48, 207, 65, 190, 81, 174, 97, 158, 113, 142, 5, 250, 21, 234, 38, 217, 54, 201, 70, 185, 86, 169, 103, 152, 119, 136, 11, 244, 27, 228, 43, 212, 59, 196, 76, 179, 92, 163, 108, 147, 124, 131],
// q64 (64 seviye)
  [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 65, 69, 73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125, 130, 134, 138, 142, 146, 150, 154, 158, 162, 166, 170, 174, 178, 182, 186, 190, 195, 199, 203, 207, 211, 215, 219, 223, 227, 231, 235, 239, 243, 247, 251, 255],
// q80 (80 seviye)
  [0, 255, 16, 239, 32, 223, 48, 207, 64, 191, 80, 175, 96, 159, 112, 143, 3, 252, 19, 236, 35, 220, 51, 204, 67, 188, 83, 172, 100, 155, 116, 139, 6, 249, 22, 233, 38, 217, 54, 201, 71, 184, 87, 168, 103, 152, 119, 136, 9, 246, 25, 230, 42, 213, 58, 197, 74, 181, 90, 165, 106, 149, 122, 133, 13, 242, 29, 226, 45, 210, 61, 194, 77, 178, 93, 162, 109, 146, 125, 130],
// q96 (96 seviye)
  [0, 255, 8, 247, 16, 239, 24, 231, 32, 223, 40, 215, 48, 207, 56, 199, 64, 191, 72, 183, 80, 175, 88, 167, 96, 159, 104, 151, 112, 143, 120, 135, 2, 253, 10, 245, 18, 237, 26, 229, 35, 220, 43, 212, 51, 204, 59, 196, 67, 188, 75, 180, 83, 172, 91, 164, 99, 156, 107, 148, 115, 140, 123, 132, 5, 250, 13, 242, 21, 234, 29, 226, 37, 218, 45, 210, 53, 202, 61, 194, 70, 185, 78, 177, 86, 169, 94, 161, 102, 153, 110, 145, 118, 137, 126, 129],
// q128 (128 seviye)
  [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64, 66, 68, 70, 72, 74, 76, 78, 80, 82, 84, 86, 88, 90, 92, 94, 96, 98, 100, 102, 104, 106, 108, 110, 112, 114, 116, 118, 120, 122, 124, 126, 129, 131, 133, 135, 137, 139, 141, 143, 145, 147, 149, 151, 153, 155, 157, 159, 161, 163, 165, 167, 169, 171, 173, 175, 177, 179, 181, 183, 185, 187, 189, 191, 193, 195, 197, 199, 201, 203, 205, 207, 209, 211, 213, 215, 217, 219, 221, 223, 225, 227, 229, 231, 233, 235, 237, 239, 241, 243, 245, 247, 249, 251, 253, 255],
// q160 (160 seviye)
  [0, 255, 8, 247, 16, 239, 24, 231, 32, 223, 40, 215, 48, 207, 56, 199, 64, 191, 72, 183, 80, 175, 88, 167, 96, 159, 104, 151, 112, 143, 120, 135, 1, 254, 9, 246, 17, 238, 25, 230, 33, 222, 41, 214, 49, 206, 57, 198, 65, 190, 73, 182, 81, 174, 89, 166, 97, 158, 105, 150, 113, 142, 121, 134, 3, 252, 11, 244, 19, 236, 27, 228, 35, 220, 43, 212, 51, 204, 59, 196, 67, 188, 75, 180, 83, 172, 91, 164, 99, 156, 107, 148, 115, 140, 123, 132, 4, 251, 12, 243, 20, 235, 28, 227, 36, 219, 44, 211, 52, 203, 60, 195, 68, 187, 76, 179, 84, 171, 92, 163, 100, 155, 108, 147, 116, 139, 124, 131, 6, 249, 14, 241, 22, 233, 30, 225, 38, 217, 46, 209, 54, 201, 62, 193, 70, 185, 78, 177, 86, 169, 94, 161, 102, 153, 110, 145, 118, 137, 126, 129],
// q192 (192 seviye)
  [0, 255, 4, 251, 8, 247, 12, 243, 16, 239, 20, 235, 24, 231, 28, 227, 32, 223, 36, 219, 40, 215, 44, 211, 48, 207, 52, 203, 56, 199, 60, 195, 64, 191, 68, 187, 72, 183, 76, 179, 80, 175, 84, 171, 88, 167, 92, 163, 96, 159, 100, 155, 104, 151, 108, 147, 112, 143, 116, 139, 120, 135, 124, 131, 1, 254, 5, 250, 9, 246, 13, 242, 17, 238, 21, 234, 25, 230, 29, 226, 33, 222, 37, 218, 41, 214, 45, 210, 49, 206, 53, 202, 57, 198, 61, 194, 65, 190, 69, 186, 73, 182, 77, 178, 81, 174, 85, 170, 89, 166, 93, 162, 97, 158, 101, 154, 105, 150, 109, 146, 113, 142, 117, 138, 121, 134, 125, 130, 2, 253, 6, 249, 10, 245, 14, 241, 18, 237, 22, 233, 26, 229, 30, 225, 34, 221, 38, 217, 42, 213, 46, 209, 50, 205, 54, 201, 58, 197, 62, 193, 66, 189, 70, 185, 74, 181, 78, 177, 82, 173, 86, 169, 90, 165, 94, 161, 98, 157, 102, 153, 106, 149, 110, 145, 114, 141, 118, 137, 122, 133, 126, 129],
// q256 (kimlik)
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255],
];

// quant seviyesi -> (bits, trits, quints)
const BTQ: number[][] = [
  [1, 0, 0], [0, 1, 0], [2, 0, 0], [0, 0, 1], [1, 1, 0], [3, 0, 0], [1, 0, 1],
  [2, 1, 0], [4, 0, 0], [2, 0, 1], [3, 1, 0], [5, 0, 0], [3, 0, 1], [4, 1, 0],
  [6, 0, 0], [4, 0, 1], [5, 1, 0], [7, 0, 0], [5, 0, 1], [6, 1, 0], [8, 0, 0],
];

// quant seviyesi -> seviye adedi (QUANT_2..QUANT_256)
const QUANT_COUNT = [2, 3, 4, 5, 6, 8, 10, 12, 16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 160, 192, 256];

// ISE bit sayisi: (scale*n + round) / divisor
const ISE_SCALE = [1, 8, 2, 7, 13, 3, 10, 18, 4, 13, 23, 5, 16, 28, 6, 19, 33, 7, 22, 38, 8];
const ISE_DIVISOR = [1, 5, 1, 3, 5, 1, 3, 5, 1, 3, 5, 1, 3, 5, 1, 3, 5, 1, 3, 5, 1];

function iseBitcount(count: number, level: number): number {
  if (level < 0 || level >= 21) return 1024;
  const d = ISE_DIVISOR[level];
  return Math.floor((ISE_SCALE[level] * count + d - 1) / d);
}

// --- bit okuyucu -------------------------------------------------------------

class Br {
  private pos = 0;
  constructor(private d: Uint8Array) {}
  bit(): number {
    const p = this.pos++;
    const byte = p >> 3;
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

// --- ISE kod cozumu ----------------------------------------------------------

// ISE dizi kodu (Arm astc-encoder portable yolunun birebir portu):
// deger basina "bits" + trit/quint blok bitleri aralikli okunur, sonra
// trit/quint paket tablosuyla birlestirilir.
function decodeIse(level: number, count: number, br: Br): number[] {
  const outv = new Array<number>(count).fill(0);
  const btq = BTQ[level];
  const bits = btq[0];
  const trits = btq[1];
  const quints = btq[2];
  const tqBlocks = new Array<number>(22).fill(0);
  let lcounter = 0;
  let hcounter = 0;
  for (let i = 0; i < count; i++) {
    outv[i] = br.bits(bits);
    if (trits) {
      const bitsToRead = [2, 2, 1, 2, 1];
      const blockShift = [0, 2, 4, 5, 7];
      const nextL = [1, 2, 3, 4, 0];
      const hIncr = [0, 0, 0, 0, 1];
      const td = br.bits(bitsToRead[lcounter]);
      tqBlocks[hcounter] |= td << blockShift[lcounter];
      hcounter += hIncr[lcounter];
      lcounter = nextL[lcounter];
    }
    if (quints) {
      const bitsToRead = [3, 2, 2];
      const blockShift = [0, 3, 5];
      const nextL = [1, 2, 0];
      const hIncr = [0, 0, 1];
      const td = br.bits(bitsToRead[lcounter]);
      tqBlocks[hcounter] |= td << blockShift[lcounter];
      hcounter += hIncr[lcounter];
      lcounter = nextL[lcounter];
    }
  }
  if (trits) {
    const tb = Math.ceil(count / 5);
    for (let i = 0; i < tb; i++) {
      const row = TRITS[tqBlocks[i]];
      for (let j = 0; j < 5; j++) {
        const k = 5 * i + j;
        if (k < count) outv[k] |= row[j] << bits;
      }
    }
  }
  if (quints) {
    const qb = Math.ceil(count / 3);
    for (let i = 0; i < qb; i++) {
      const row = QUINTS[tqBlocks[i]];
      for (let j = 0; j < 3; j++) {
        const k = 3 * i + j;
        if (k < count) outv[k] |= row[j] << bits;
      }
    }
  }
  return outv;
}

// --- blok modu ---------------------------------------------------------------

interface BlockModeInfo {
  wx: number;
  wy: number;
  dual: boolean;
  level: number;
}

// Arm decode_block_mode_2d portu (Apache-2.0 referans; spesifikasyon sabiti)
function decodeBlockMode2d(mode: number): BlockModeInfo | null {
  let baseQuant = (mode >> 4) & 1;
  let h = (mode >> 9) & 1;
  let dual = (mode >> 10) & 1;
  const a = (mode >> 5) & 0x3;
  let wx = 0;
  let wy = 0;

  if ((mode & 3) !== 0) {
    baseQuant |= (mode & 3) << 1;
    let b = (mode >> 7) & 3;
    switch ((mode >> 2) & 3) {
      case 0:
        wx = b + 4;
        wy = a + 2;
        break;
      case 1:
        wx = b + 8;
        wy = a + 2;
        break;
      case 2:
        wx = a + 2;
        wy = b + 8;
        break;
      case 3: {
        b &= 1;
        if (mode & 0x100) {
          wx = b + 2;
          wy = a + 2;
        } else {
          wx = a + 2;
          wy = b + 6;
        }
        break;
      }
    }
  } else {
    baseQuant |= ((mode >> 2) & 3) << 1;
    if (((mode >> 2) & 3) === 0) return null;
    const b = (mode >> 9) & 3;
    switch ((mode >> 7) & 3) {
      case 0:
        wx = 12;
        wy = a + 2;
        break;
      case 1:
        wx = a + 2;
        wy = 12;
        break;
      case 2:
        wx = a + 6;
        wy = b + 6;
        dual = 0;
        h = 0;
        break;
      case 3:
        switch ((mode >> 5) & 3) {
          case 0:
            wx = 6;
            wy = 10;
            break;
          case 1:
            wx = 10;
            wy = 6;
            break;
          default:
            return null;
        }
        break;
    }
  }

  const weightCount = wx * wy * (dual + 1);
  const level = baseQuant - 2 + 6 * h;
  if (level < 0 || level > 11) return null;
  const wBits = iseBitcount(weightCount, level);
  if (weightCount > 64 || wBits < 13 || wBits > 96) return null;
  return { wx, wy, dual: dual !== 0, level };
}

// --- partition hash ----------------------------------------------------------

function hash52(inp: number): number {
  let v = inp >>> 0;
  v ^= v >>> 15;
  v = Math.imul(v, 0xeede0891) >>> 0;
  v ^= v >>> 5;
  v = (v + ((v << 16) >>> 0)) >>> 0;
  v ^= v >>> 7;
  v ^= v >>> 3;
  v = (v ^ ((v << 6) >>> 0)) >>> 0;
  v ^= v >>> 17;
  return v >>> 0;
}

// Arm select_partition portu
function selectPartition(seed: number, x: number, y: number, z: number, pc: number, small: boolean): number {
  let sx = x;
  let sy = y;
  let sz = z;
  if (small) {
    sx <<= 1;
    sy <<= 1;
    sz <<= 1;
  }
  const sd = seed + (pc - 1) * 1024;
  const rnum = hash52(sd >>> 0);
  let s1 = rnum & 0xf;
  let s2 = (rnum >>> 4) & 0xf;
  let s3 = (rnum >>> 8) & 0xf;
  let s4 = (rnum >>> 12) & 0xf;
  let s5 = (rnum >>> 16) & 0xf;
  let s6 = (rnum >>> 20) & 0xf;
  let s7 = (rnum >>> 24) & 0xf;
  let s8 = (rnum >>> 28) & 0xf;
  let s9 = (rnum >>> 18) & 0xf;
  let s10 = (rnum >>> 22) & 0xf;
  let s11 = (rnum >>> 26) & 0xf;
  let s12 = ((rnum >>> 30) | (rnum << 2)) & 0xf;
  s1 = (s1 * s1) & 0xffff;
  s2 = (s2 * s2) & 0xffff;
  s3 = (s3 * s3) & 0xffff;
  s4 = (s4 * s4) & 0xffff;
  s5 = (s5 * s5) & 0xffff;
  s6 = (s6 * s6) & 0xffff;
  s7 = (s7 * s7) & 0xffff;
  s8 = (s8 * s8) & 0xffff;
  s9 = (s9 * s9) & 0xffff;
  s10 = (s10 * s10) & 0xffff;
  s11 = (s11 * s11) & 0xffff;
  s12 = (s12 * s12) & 0xffff;

  let sh1: number;
  let sh2: number;
  if (sd & 1) {
    sh1 = sd & 2 ? 4 : 5;
    sh2 = pc === 3 ? 6 : 5;
  } else {
    sh1 = pc === 3 ? 6 : 5;
    sh2 = sd & 2 ? 4 : 5;
  }
  const sh3 = sd & 0x10 ? sh1 : sh2;

  s1 >>= sh1;
  s2 >>= sh2;
  s3 >>= sh1;
  s4 >>= sh2;
  s5 >>= sh1;
  s6 >>= sh2;
  s7 >>= sh1;
  s8 >>= sh2;
  s9 >>= sh3;
  s10 >>= sh3;
  s11 >>= sh3;
  s12 >>= sh3;

  let aa = (s1 * sx + s2 * sy + s11 * sz + (rnum >>> 14)) & 0x3f;
  let bb = (s3 * sx + s4 * sy + s12 * sz + (rnum >>> 10)) & 0x3f;
  let cc = (s5 * sx + s6 * sy + s9 * sz + (rnum >>> 6)) & 0x3f;
  let dd = (s7 * sx + s8 * sy + s10 * sz + (rnum >>> 2)) & 0x3f;

  if (pc <= 3) dd = 0;
  if (pc <= 2) cc = 0;
  if (pc <= 1) bb = 0;

  if (aa >= bb && aa >= cc && aa >= dd) return 0;
  if (bb >= cc && bb >= dd) return 1;
  if (cc >= dd) return 2;
  return 3;
}

// --- yardimcilar -------------------------------------------------------------

function clamp255(v: number): number {
  return v < 0 ? 0 : v > 255 ? 255 : v;
}

// Mavi daralma kontrolu (Arm uncontract_color portu)
function uncontract(c: number[]): number[] {
  const r = (c[0] + c[2]) >> 1;
  const g = (c[1] + c[2]) >> 1;
  return [r, g, c[2], c[3]];
}

// Arm bit_transfer_signed portu: a = delta (MSB kaynagi), b = taban
function bitTransferSigned(a: number[], b: number[]): void {
  for (let k = 0; k < 4; k++) {
    b[k] = ((b[k] >>> 1) | (a[k] & 0x80)) & 0xffff;
    a[k] = (a[k] << 25) >> 26;
  }
}

type Ep = [number, number, number, number];

// LDR CEM endpoint acma (Arm unpack_color_endpoints LDR yolu; HDR -> null)
function unpackLdrEndpoints(fmt: number, v: number[]): Ep[] | null {
  switch (fmt) {
    case 0: {
      // LDR luminance dogrudan
      const l0 = v[0];
      const l1 = v[1];
      return [
        [l0, l0, l0, 255],
        [l1, l1, l1, 255],
      ];
    }
    case 1: {
      // LDR luminance taban+ofset
      const v0 = v[0];
      const v1 = v[1];
      const l0 = (v0 >> 2) | (v1 & 0xc0);
      let l1 = l0 + (v1 & 0x3f);
      if (l1 > 255) l1 = 255;
      return [
        [l0, l0, l0, 255],
        [l1, l1, l1, 255],
      ];
    }
    case 4: {
      // LDR luminance+alfa dogrudan
      return [
        [v[0], v[0], v[0], v[2]],
        [v[1], v[1], v[1], v[3]],
      ];
    }
    case 5: {
      // LDR luminance+alfa taban+ofset (Arm luminance_alpha_delta_unpack portu)
      let lum0 = v[0];
      let lum1 = v[1];
      let a0 = v[2];
      let a1 = v[3];
      lum0 |= (lum1 & 0x80) << 1;
      a0 |= (a1 & 0x80) << 1;
      lum1 &= 0x7f;
      a1 &= 0x7f;
      if (lum1 & 0x40) lum1 -= 0x80;
      if (a1 & 0x40) a1 -= 0x80;
      lum0 >>= 1;
      lum1 >>= 1;
      a0 >>= 1;
      a1 >>= 1;
      lum1 += lum0;
      a1 += a0;
      return [
        [clamp255(lum0), clamp255(lum0), clamp255(lum0), clamp255(a0)],
        [clamp255(lum1), clamp255(lum1), clamp255(lum1), clamp255(a1)],
      ];
    }
    case 6: {
      // LDR RGB taban+olcek
      const s = v[3];
      const e1: Ep = [v[0], v[1], v[2], 255];
      const e0: Ep = [(v[0] * s) >> 8, (v[1] * s) >> 8, (v[2] * s) >> 8, 255];
      return [e0, e1];
    }
    case 8: {
      // LDR RGB dogrudan (mavi daralma + takas)
      let e0: Ep = [v[0], v[2], v[4], 0];
      let e1: Ep = [v[1], v[3], v[5], 0];
      const s0 = e0[0] + e0[1] + e0[2];
      const s1 = e1[0] + e1[1] + e1[2];
      if (s0 > s1) {
        e0 = uncontract(e0);
        e1 = uncontract(e1);
        const t = e0;
        e0 = e1;
        e1 = t;
      }
      e0[3] = 255;
      e1[3] = 255;
      return [e0, e1];
    }
    case 9: {
      // LDR RGB delta
      let e0: Ep = [v[0], v[2], v[4], 0];
      let e1: Ep = [v[1], v[3], v[5], 0];
      bitTransferSigned(e1, e0);
      const rgbSum = e1[0] + e1[1] + e1[2];
      for (let k = 0; k < 4; k++) e1[k] = e1[k] + e0[k];
      if (rgbSum < 0) {
        e0 = uncontract(e0);
        e1 = uncontract(e1);
        const t = e0;
        e0 = e1;
        e1 = t;
      }
      for (let k = 0; k < 4; k++) {
        e0[k] = clamp255(e0[k]);
        e1[k] = clamp255(e1[k]);
      }
      e0[3] = 255;
      e1[3] = 255;
      return [e0, e1];
    }
    case 10: {
      // LDR RGB taban+olcek + alfa dogrudan (Arm rgb_scale_alpha_unpack portu)
      const s = v[3];
      const e1: Ep = [v[0], v[1], v[2], v[5]];
      const e0: Ep = [(v[0] * s) >> 8, (v[1] * s) >> 8, (v[2] * s) >> 8, v[4]];
      return [e0, e1];
    }
    case 12: {
      // LDR RGBA dogrudan
      let e0: Ep = [v[0], v[2], v[4], v[6]];
      let e1: Ep = [v[1], v[3], v[5], v[7]];
      const s0 = e0[0] + e0[1] + e0[2];
      const s1 = e1[0] + e1[1] + e1[2];
      if (s0 > s1) {
        e0 = uncontract(e0);
        e1 = uncontract(e1);
        const t = e0;
        e0 = e1;
        e1 = t;
      }
      return [e0, e1];
    }
    case 13: {
      // LDR RGBA delta
      let e0: Ep = [v[0], v[2], v[4], v[6]];
      let e1: Ep = [v[1], v[3], v[5], v[7]];
      bitTransferSigned(e1, e0);
      const rgbSum = e1[0] + e1[1] + e1[2];
      for (let k = 0; k < 4; k++) e1[k] = e1[k] + e0[k];
      if (rgbSum < 0) {
        e0 = uncontract(e0);
        e1 = uncontract(e1);
        const t = e0;
        e0 = e1;
        e1 = t;
      }
      for (let k = 0; k < 4; k++) {
        e0[k] = clamp255(e0[k]);
        e1[k] = clamp255(e1[k]);
      }
      return [e0, e1];
    }
    default:
      return null; // 2,3,7,11,14,15 = HDR -> gri kepenk
  }
}

// HDR CEM kumesi (gri kepenk politikasi)
function isHdrCem(fmt: number): boolean {
  return fmt === 2 || fmt === 3 || fmt === 7 || fmt === 11 || fmt === 14 || fmt === 15;
}

// --- ana cozucu --------------------------------------------------------------

let hdrBlockCount = 0;
let errBlockCount = 0;

export function astcDecodeNote(): string {
  return (
    'ASTC LDR (CEM 0,1,4,5,6,8,9,10,12,13) tam cozum + void-extent + partition + dual-plane; ' +
    'HDR CEM bloklari (' + hdrBlockCount + ' adet) ve hatali bloklar (' + errBlockCount +
    ' adet) gri ile gosterilir'
  );
}

export function decodeAstcBlock(
  d: Buffer,
  off: number,
  rgba: Uint8Array,
  x0: number,
  y0: number,
  w: number,
  blockW: number,
  blockH: number,
): void {
  const fillGray = (): void => {
    errBlockCount++;
    for (let i = 0; i < blockH; i++)
      for (let j = 0; j < blockW; j++) {
        const ix = x0 + j;
        const iy = y0 + i;
        if (ix < 0 || iy < 0 || ix >= w) continue;
        const o = (iy * w + ix) * 4;
        if (o < 0 || o + 3 >= rgba.length) continue;
        rgba[o] = 32;
        rgba[o + 1] = 32;
        rgba[o + 2] = 32;
        rgba[o + 3] = 255;
      }
  };
  const fillUniform = (r: number, g: number, b: number, a: number): void => {
    for (let i = 0; i < blockH; i++)
      for (let j = 0; j < blockW; j++) {
        const ix = x0 + j;
        const iy = y0 + i;
        if (ix < 0 || iy < 0 || ix >= w) continue;
        const o = (iy * w + ix) * 4;
        if (o < 0 || o + 3 >= rgba.length) continue;
        rgba[o] = r;
        rgba[o + 1] = g;
        rgba[o + 2] = b;
        rgba[o + 3] = a;
      }
  };

  if (off < 0 || off + 16 > d.length) {
    fillGray();
    return;
  }

  const bytes: number[] = [];
  for (let i = 0; i < 16; i++) bytes.push(d[off + i]);

  // 11-bit blok modu
  const blockMode = bytes[0] | (bytes[1] << 8) | ((bytes[2] & 0x1f) << 16);
  const bm11 = blockMode & 0x7ff;

  // void-extent: (mode & 0x1FF) == 0x1FC
  if ((bm11 & 0x1ff) === 0x1fc) {
    const isF16 = (blockMode & 0x200) !== 0;
    const rsv = (blockMode >> 10) & 3;
    if (isF16 || rsv !== 3) {
      if (isF16) hdrBlockCount++;
      fillGray();
      return;
    }
    // LDR void-extent: 4 x unorm16 (bayt 8..15); 8-bit cikis = ust 8 bit
    const r16 = bytes[8] | (bytes[9] << 8);
    const g16 = bytes[10] | (bytes[11] << 8);
    const b16 = bytes[12] | (bytes[13] << 8);
    const a16 = bytes[14] | (bytes[15] << 8);
    fillUniform(r16 >> 8, g16 >> 8, b16 >> 8, a16 >> 8);
    return;
  }

  const bm = decodeBlockMode2d(bm11);
  if (!bm || bm.wx * bm.wy < 2) {
    fillGray();
    return;
  }

  // agirlik akisi: baytlar ters + bitler ters (bswapped)
  const bsw = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    const b = bytes[15 - i];
    let r = 0;
    for (let k = 0; k < 8; k++) r |= ((b >> k) & 1) << (7 - k);
    bsw[i] = r;
  }

  const weightCount = bm.wx * bm.wy;
  const realWeightCount = bm.dual ? weightCount * 2 : weightCount;
  const bitsForWeights = iseBitcount(realWeightCount, bm.level);
  const brW = new Br(bsw);
  const rawW = decodeIse(bm.level, realWeightCount, brW);
  const wq = WQ_UNQUANT[bm.level];
  const plane1 = new Array<number>(weightCount);
  const plane2 = new Array<number>(weightCount);
  if (bm.dual) {
    for (let i = 0; i < weightCount; i++) {
      plane1[i] = wq[rawW[2 * i]];
      plane2[i] = wq[rawW[2 * i + 1]];
    }
  } else {
    for (let i = 0; i < weightCount; i++) plane1[i] = wq[rawW[i]];
  }

  // ana akis
  const br = new Br(new Uint8Array(bytes));
  br.bits(11); // blok modu atla
  const partitionCount = br.bits(2) + 1;
  if (bm.dual && partitionCount === 4) {
    fillGray();
    return;
  }

  let belowWeightsPos = 128 - bitsForWeights;
  let fmts: number[];
  let partitionIndex = 0;
  let highpartSize = 0;

  if (partitionCount === 1) {
    fmts = [br.bits(4)];
  } else {
    highpartSize = 3 * partitionCount - 4;
    belowWeightsPos -= highpartSize;
    br.pos = 13 + 10; // partition indeksi 10 bit atlanir
    const encLow = br.bits(6);
    // yuksek kisim: belowWeightsPos konumundan (orijinal akis)
    const brHigh = new Br(new Uint8Array(bytes));
    brHigh.pos = belowWeightsPos;
    const encHigh = brHigh.bits(highpartSize);
    const encType = encLow | (encHigh << 6);
    const baseclass = encType & 3;
    if (baseclass === 0) {
      const f = (encType >> 2) & 0xf;
      fmts = new Array<number>(partitionCount).fill(f);
      belowWeightsPos += highpartSize;
      highpartSize = 0;
    } else {
      let bitpos = 2;
      const bc = baseclass - 1;
      fmts = [];
      for (let i = 0; i < partitionCount; i++) {
        fmts.push((((encType >> bitpos) & 1) + bc) << 2);
        bitpos++;
      }
      for (let i = 0; i < partitionCount; i++) {
        fmts[i] |= (encType >> bitpos) & 3;
        bitpos += 2;
      }
    }
    const brPi = new Br(new Uint8Array(bytes));
    brPi.pos = 13;
    partitionIndex = brPi.bits(10);
  }

  for (const f of fmts) {
    if (f === 15) {
      fillGray();
      return;
    }
  }

  let colorIntegerCount = 0;
  for (const f of fmts) colorIntegerCount += ((f >> 2) + 1) * 2;
  if (colorIntegerCount > 18) {
    fillGray();
    return;
  }

  const colorBitsArr = [-1, 111, 99, 99, 99];
  let colorBits = colorBitsArr[partitionCount] - bitsForWeights - highpartSize - (bm.dual ? 2 : 0);
  if (colorBits < 0) colorBits = 0;
  if (colorBits > 127) colorBits = 127;
  const colorLevel = QMODE[colorIntegerCount >> 1][colorBits];
  if (colorLevel < 4) {
    fillGray();
    return;
  }

  // renk tamsayilari (orijinal akis)
  br.pos = partitionCount === 1 ? 17 : 29;
  const rawC = decodeIse(colorLevel, colorIntegerCount, br);
  const cu = COLOR_UNQUANT[colorLevel - 4];
  const vals: number[] = [];
  for (let i = 0; i < colorIntegerCount; i++) vals.push(cu[rawC[i]] ?? 0);

  // dual-plane 2. duzlem bileseni
  let plane2Component = -1;
  if (bm.dual) {
    const brP2 = new Br(new Uint8Array(bytes));
    brP2.pos = belowWeightsPos - 2;
    plane2Component = brP2.bits(2);
  }

  // partition atamalari
  const texelCount = blockW * blockH;
  const small = texelCount < 32;
  const partOfTexel = new Array<number>(texelCount);
  for (let ty = 0; ty < blockH; ty++)
    for (let tx = 0; tx < blockW; tx++) {
      partOfTexel[ty * blockW + tx] = selectPartition(partitionIndex, tx, ty, 0, partitionCount, small);
    }

  // her partition icin endpoint'leri ac
  const eps: (Ep[] | null)[] = [];
  let vi = 0;
  for (let p = 0; p < partitionCount; p++) {
    const f = fmts[p];
    const nvals = 2 * ((f >> 2) + 1);
    const sub = vals.slice(vi, vi + nvals);
    vi += nvals;
    if (isHdrCem(f)) {
      hdrBlockCount++;
      eps.push(null);
    } else {
      eps.push(unpackLdrEndpoints(f, sub));
    }
  }

  // agirlik infill (Arm compute_decimation_info 2D portu)
  const texelsX = blockW;
  const texelsY = blockH;
  const scaleX = Math.floor((1024 + Math.floor(texelsX / 2)) / (texelsX - 1));
  const scaleY = Math.floor((1024 + Math.floor(texelsY / 2)) / (texelsY - 1));

  // HDR / hatali partition varsa gri
  if (eps.some((e) => e === null)) {
    fillGray();
    return;
  }

  for (let ty = 0; ty < blockH; ty++)
    for (let tx = 0; tx < blockW; tx++) {
      const texel = ty * blockW + tx;
      const part = partOfTexel[texel];
      const ep = eps[part] as Ep[];
      const ep0 = ep[0];
      const ep1 = ep[1];

      // agirlik hesabi
      const xw = ((scaleX * tx * (bm.wx - 1) + 32) >> 6) & 0x7fffffff;
      const yw = ((scaleY * ty * (bm.wy - 1) + 32) >> 6) & 0x7fffffff;
      const xfrac = xw & 0xf;
      const yfrac = yw & 0xf;
      const xint = xw >> 4;
      const yint = yw >> 4;
      const qw0 = xint + yint * bm.wx;
      const qw1 = qw0 + 1;
      const qw2 = qw0 + bm.wx;
      const qw3 = qw2 + 1;
      const prod = xfrac * yfrac;
      const wt3 = (prod + 8) >> 4;
      const wt1 = xfrac - wt3;
      const wt2 = yfrac - wt3;
      const wt0 = 16 - xfrac - yfrac + wt3;

      let wsum = 0;
      const taps: [number, number][] = [
        [qw0, wt0],
        [qw1, wt1],
        [qw2, wt2],
        [qw3, wt3],
      ];
      for (const [qi, c] of taps) {
        if (c !== 0 && qi >= 0 && qi < weightCount) wsum += plane1[qi] * c;
      }
      const w1 = (wsum + 8) >> 4;

      let comps: number[] = [w1, w1, w1, w1];
      if (bm.dual && plane2Component >= 0 && plane2Component < 4) {
        let wsum2 = 0;
        for (const [qi, c] of taps) {
          if (c !== 0 && qi >= 0 && qi < weightCount) wsum2 += plane2[qi] * c;
        }
        const w2 = (wsum2 + 8) >> 4;
        comps = [w1, w1, w1, w1];
        comps[plane2Component] = w2;
      }

      // 16-bit interpolasyon -> 8-bit (ust 8 bit)
      const out: Ep = [0, 0, 0, 0];
      for (let k = 0; k < 4; k++) {
        const c16 = ep0[k] * 257 + (((ep1[k] * 257 - ep0[k] * 257) * comps[k] + 32) >> 6);
        out[k] = c16 >> 8;
      }

      const ix = x0 + tx;
      const iy = y0 + ty;
      if (ix < 0 || iy < 0 || ix >= w) continue;
      const o = (iy * w + ix) * 4;
      if (o < 0 || o + 3 >= rgba.length) continue;
      rgba[o] = out[0];
      rgba[o + 1] = out[1];
      rgba[o + 2] = out[2];
      rgba[o + 3] = out[3];
    }
}
