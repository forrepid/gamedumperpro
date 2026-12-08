# Entegrasyon Araştırması — 6 GitHub Deposu (0.7.0 planlama)

Tarih: 2026-11-21 · Yöntem: README + lisans + kaynak yapısı incelemesi (upstream master/main)
Amaç: "özellik / fonksiyon / çözücü / çıkarıcı / gösterici" olarak platforma eklenebilecek
yetenekleri belirlemek ve yapılacaklar listesine (CAPABILITIES.md §D) işlemek.

Genel ilke: kod kopyalama yerine **format bilgisi + davranış referansı** ile kendi
sıfır-bağımlılık TS/C++ uygulamalarımızı yazmak (GPL hariç; GPL kod vendoring yapılmaz).

---

## 1. AssetRipper.TextureDecoder (C#, MIT)

**Ne yapar:** GPU blok-sıkıştırılmış dokuları CPU'da çözen yönetimli kütüphane.
bcdec (MIT) ve uTinyRipper (MIT) kodlarından fork. Unity `TextureFormat` kapsamı.

**Kapsadığı formatlar:**
- BC1/BC2/BC3 (DXT1/3/5), BC4 (ATI1), BC5 (ATI2), BC6H (HDR), BC7
- ETC1, ETC2, EAC (R11/RG11 + signed varyantları)
- ASTC 4x4 … 12x12 (LDR sRGB/linear; HDR hariç)
- PVRTC 2bpp/4bpp (KALAY: tarihî; düşük öncelik)
- Ayrıca Unity'nin `TextureFormat` enum eşlemesi (bloklar arası dönüşüm tablosu)

**Bizde karşılığı:** Web platformunda **Doku Çözücü + Gösterici**:
- Konteyner tanıma: DDS (magic `DDS `+ DDSD_*, DX10 ext header → DXGI format eşlemesi),
  KTX/KTX2 (`«KTX 11»` / `KTX 22»`), PVR (`PVR\x03`), ASTC raw (`\x13\xAB\xA1\x5C` header),
  Unity `.tex`/Texture2D blob'u (high-level: genişlik/yükseklik/format header'lı upload'lar)
- Yazılım çözücü (TS, sıfır bağımlılık): BC1/BC3/BC4/BC5 → faz 1 (en yaygın);
  BC7/BC6H → faz 2 (dönüşüm tabloları büyük); ETC1/ETC2 → faz 1; ASTC → faz 2
- Çıktı: RGBA raster → server'da minik PNG encoder (zlib + chunk yazıcı) →
  `/api/uploads/[id]/texture` ile önizleme + kanal izolasyonu (RGB/A görüntüleme)
- UI: "Doku" sekmesi (uygulananamayan formatta dürüst uyarı; IV/PNG indir)

**Yapılacak (CAPABILITIES D-1):** `src/lib/analysis/texture.ts` + API + UI sekmesi.
Effort: orta. Lisans: MIT (kod değil, format davranışı referansı — bcdec zaten MIT algoritma).
**DURUM 0.7.0+0.7.1:** faz 1+2 TAMAMLANDI (bkz. CAPABILITIES 1.34/1.35: BC1/BC2/BC3/
BC4/BC5 + ETC1/ETC2/EAC, DDS/KTX/KTX2/PVR/ASTC tanıma + PNG encoder + "Doku" sekmesi
kanal izolasyonu; faz 2: BC7/BC6H bcdec-referans 905/905 vektör + ASTC LDR
Arm-referans 64/64 blok + HDR CEM gri kepenk). Bu depo için açık madde KALMADI.

---

## 2. zyantific/zydis (C, MIT)

**Ne yapar:** Tam x86/x86-64 (tüm ISA uzantıları) çözücü + formatter + encoder;
libc'siz, tahsis yok, tablo-temelli, thread-safe. Firefox/WebKit/x64dbg prod kullanımı.

**Bizde mevcut durum:** `src/lib/analysis/disasm.ts` = Intel SDM temelli **alt-küme**
çözücü (x86-64 yaygın komutlar; AVX-512/VMX/SHA/AES vb. bilinmeyen). C++ motor graf
hattı decoder-free (E8/E9 sayacı + jcc taraması).

**Entegrasyon seçenekleri (değerlendirme):**
- (a) **Vendoring** (`DumperPro/vendor/zydis/`, CMake alt-dizin): tam çözücü; `--asm`
  bayrağı + HexTool/serve'e gömülü listeleme + B-4 CFG doğrulaması + A-8 il2cpp
  metod boyut kesinleştirme. Maliyet: ~1.5 MB tablo kodu, derleme süresi artışı,
  MinGW/Linux/gcc uyumlu (C11, libc'siz). ÖNERİLEN: faz 2.
- (b) **TS tarafı güçlendirme**: `disasm.ts`'e E8/E9-rel göstergesi, AVX (VEX) minimum
  uzunluk çözümü eklemek. ÖNERİLEN: faz 1 (CFG için yeterli uzunluk çözümü zaten var).
- Not: zydis WASM build'i (npm `zydis-wasm` benzeri) de mümkün ama gateway/derleme
  bağımlılığı eklediği için tercih edilmez.

**Yapılacak (CAPABILITIES D-2):** faz 1: TS disasm uzantısı; faz 2: C++ vendoring + `--asm`.
Effort: faz 1 düşük / faz 2 orta-yüksek. Lisans: MIT.
**DURUM 0.7.0+0.7.2:** faz 1+2 TAMAMLANDI (bkz. CAPABILITIES 1.34/1.36: TS disasm
VEX uzunluk çözümü; Zydis v4.1.1 vendoring `DumperPro/vendor/zydis` + `asm 0.1.0`
modülü + `--asm`/`--asm-json` + blob doğrulaması). Bu depo için açık madde KALMADI.

---

## 3. atenfyr/UAssetAPI (C#, MIT)

**Ne yapar:** UE .uasset/.umap düşük-seviye okuma+YAZMA (4.13 → 5.7), 100+ property
tipi, 12 export tipi, JSON dışa/içe aktarma (ikili eşitlik korunur), Kismet (Blueprint)
bytecode okuma/yazma, `.usmap` (unversioned) okuma, güçlü hata toleransı.

**Bizde mevcut durum:** `src/lib/analysis/gamefiles.ts` uasset hattı yalnızca
PackageFileSummary + isim tablosu (B-8'in "FModel derinliği" eşiği bu değildi).

**Entegrasyon planı (web TS, UAssetAPI davranışı referans):**
- Faz 1 (B-8 TAMAMLANDI sayılır): Import/Export tabloları + ClassIndex,
  export başına **property ağacı** (FPropertyTag yürüyüşü: Int/Float/Bool/Str/Name/
  Object/Struct/Array/Set/Map/Enum/Byte/SoftObject/Delegate + StructPath),
  objeye-özgü vurgular (DataTable satırları, Blueprint default'ları), JSON dışa aktarma
- Faz 2: export data pointer'larıyla export içeriği ayrıştırma; Kismet bytecode
  LEX yürüyüşü (yalnız opcode + operand gösterimi; yazma yok)
- Faz 3: `.usmap` okuyucu (unversioned asset'lerde tip isimleri)
- UI: "Asset Derinliği" görünümü — oyundosyalari sekmesi altında export tablosu +
  property ağacı (ağaç view) + arama + JSON indir
- Sınırlar: YAZMA desteklenmez (yalnızca okuma/gösterim; düzenleme save editor
  kapsamında kalır), pak/ucas içindeki asset'ler için önce depaketleme gerekir
  (mevcut PakLister yalnızca listeler — faz 4: STORE kayıtlarının çekilmesi)

**Yapılacak (CAPABILITIES D-3):** `src/lib/analysis/ueasset.ts` + API + UI. Effort: yüksek
(faz 1 orta). Lisans: MIT.
**DURUM 0.7.3:** faz 1+2+3 TAMAMLANDI (0.7.0/0.7.2) + faz 4 "unversioned
property yürüyüşü (.usmap schema)" TAMAMLANDI (bkz. CAPABILITIES 1.37;
`unversioned.ts`: FUnversionedHeader fragment/zero-maske + schema-driven değer
akışı + özel struct formatları + super sema zinciri; kardes .usmap eşleştirme
+ UI rozetleri; 30 PASS fixture). Bu depo için açık madde KALMADI.

---

## 4. FModel/Snooper (C#, GPL-3) — CUE4Parse ekosistemi

**Ne yapar:** Snooper = CUE4Parse ile parse edilen UE paketleri için gerçek-zamanlı
OpenGL 4.6 3D gösterici (actor/component/system, GPU-driven pipeline). FModel =
paket çıkarma + görüntüleme arayüzü. Asıl bilgi değeri **CUE4Parse** katmanında.

**Lisans kısıtı:** GPL-3 → kod vendoring YAPILMAZ. Yalnızca format/davranış bilgi
referansı (MIT/Apache ekosistemde toplanmış format bilgisi zaten kamuya açık).

**Entegrasyon planı (parça parça):**
- Faz 1 (D-4a): pak **directory index** haritası (v10/v11 primary index +
  directory index; FModel derinliği) → upload ağacında pak içeriği klasör görünümü
- Faz 2 (D-4b): AES anahtar girdisi ile **şifreli pak index** çözümleme
  (kullanıcı anahtarı girişi; diskte saklanmaz — save editor'deki AES hattının
  genişletmesi)
- Faz 3 (D-4c): uasset/umap dışında Texture2D/SkeletalMesh serileştirme şablonları
  → Doku Görüntüleyici (#1) ve ileride **WebGL mesh önizleme** (Snooper'ın web
  karşılığı; Three.js ile `src/components` içinde) — büyük madde, ayrı planlama
- Faz 4: `.utoc/.ucas` IoStore'dan asset çekip ueasset (#3) hattına besleme

**Yapılacak (CAPABILITIES D-4):** yukarıdaki fazlar; Effort: faz başına orta.
Lisans: GPL-3 (kod yok; referans yalnızca format bilgisi).
**DURUM 0.7.4:** faz 1+2+4 TAMAMLANDI (0.7.0/0.7.1); faz 3 "WebGL mesh
önizleme" TAMAMLANDI (bkz. CAPABILITIES 1.38): StaticMesh render data tam
yürüyüşü (mesh.ts; CUE4Parse davranışı referans — FabianFG/CUE4Parse'e taşınan
reponun UStaticMesh/FStaticMeshRenderData/FStaticMeshLODResources/VertexBuffer/
IndexBuffer kaynak incelemesi) + binary glTF 2.0 (GLB) + OBJ dışa aktarım +
three.js WebGL görüntüleyici ("Mesh" sekmesi; orbit/wireframe/bölüm
görünürlüğü) + kardes .uexp birleşik akis + epic sürüm eşiği düzeltmesi
(TemplateIndex=508, StructGuid=441, PropertyGuid=503, InnerArrayTag=500 —
3 bağımsız kaynak çapraz-dogrulandı) + paket-özeti custom version çözümü.
**DURUM 0.7.5:** faz 3b "SkeletalMesh tam serileştirme" TAMAMLANDI (bkz.
CAPABILITIES 1.39): USkeletalMesh post-props üst yürüyüşü (ImportedBounds +
SkeletalMaterials raw + FReferenceSkeleton kemik/pozlar) + FSkeletalMeshRenderData
yolu (SerializeRenderItem yeni+legacy, SerializeStreamedData 13 aşama birebir:
FMultisizeIndexContainer + pozisyon/tangent/UV/renk bufferlari +
FSkinWeightVertexBuffer 3 duzen (4.24 öncesi / 4.24-4.26 / 4.26+
UnlimitedBoneInfluences değişken lookup) + adjacency + cloth + skin weight
profiles + ray tracing + morph buffers + vertex attributes + half edges) +
BoneMap üzerinden ref-skeleton joint çözümü + GLB skin (JOINTS_0/WEIGHTS_0 +
inverseBindMatrices + bone node hiyerarşisi) + web viewer iskelet üstü çizimi
(SkeletonHelper). Bu depo için açık madde KALMADI.

---

## 5. NotOfficer/EpicManifestParser (C#, MIT) — "steam, epic, gog, unreal toplu"

**Ne yapar:** Epic Games `.manifest` (chunked manifest) çözücü + CDN indirci:
Manifest header (magic `0x44AF44`), sürüm alanları, ChunkManifest → ChunkPartList
(hash/offset/size zinciri), FileManifest listesi, CDN URL'leri (`.cloudappmanifest`
kaynakları), custom fields, devam edilebilir indirme.

**Kullanıcının isteği:** steam + epic + gog + unreal "toplu" mağaza manifestosu
okuma. Mağaza başına format farklıdır; kapsamı şu şekilde çözebiliriz:

| Mağaza / dosya | Format | Bizde durum |
|---|---|---|
| Epic `.manifest` | Chunked manifest (ikili) | **YOK → yazılacak** (magic 0x44AF44, sürüm yürüyüşü, FileManifest + ChunkPart tabloları, BuildVersion, AppName, CDN listesi) |
| Epic `.item` / `.cloudappmanifest` | JSON | YOK → JSON yürüyüşü ( DisplayName/InstallLocation/… ) |
| Steam `appmanifest_*.acf` | VDF (Valve) | **VAR** (`src/lib/analysis/vdf.ts` — parse+edit) → mağaza sekmesinde sunum |
| Steam `.manifest`/depotcache (depo manifest) | Protobuf + ikili | **kısmi** → best-effort alan yürüyüşü (yalnızca depot id / file count; tam protobuf şema faz 2) |
| GOG Galaxy `.galaxy` / fileHashTable | JSON/ikili | YOK → JSON yürüyüşü (gameID/entries hash tablosu) |
| Unreal manifestoları | `BuildManifest.xml` (epic unreal) | XML yürüyüşü (ManifestName/AppName/BuildVersion/FileManifest satırları) |

**UI:** "Mağaza Manifestoları" sekmesi — dosya tipine göre kartlar (oyun adı, sürüm,
boyut toplamları, dosya sayımı, chunk istatistikleri, CDN URL listesi, arama).

**Yapılacak (CAPABILITIES D-5):** `src/lib/analysis/storemanifest.ts` + API + UI.
Effort: orta. Lisans: MIT.
**DURUM 0.7.0:** TAMAMLANDI (bkz. CAPABILITIES 1.34: Epic .manifest legacy+modern
magic + .item/.cloudappmanifest JSON + BuildManifest.xml + Steam .acf (vdf.ts
sunum) + depot manifest yüzeysel yürüyüş + GOG galaxy JSON + "Mağaza" sekmesi).
Bu depo için açık madde KALMADI.

---

## 6. getsentry/Ben.Demystifier (C#, Apache-2.0)

**Ne yapar:** .NET yığın izlerini derleyici-dönüşümlü (`<MoveNext>d__24`,
`<Method>d__4`, lambda ordinal'ları) yerine **kaynak-kod formatına** çözümleyen
kütüphane: async/iterator/lambda/local-function/tuple dönüş çözümleme.

**Bizde karşılığı (2 hat):**
1. **Crash/log gösterici (esas istek):** oyun logları (.NET/mono stack trace'leri
   içerir: Unity `player.log`, `output_log.txt`, Steam crash dizinleri) →
   - Frame demystify: `TypeName`+`<Method>d__N`+`MoveNext` → `TypeName.Method`
     (async/iterator), `+<>c__DisplayClass` → lambda ordinal, generics backtick
     çözümü, `--- End of stack trace ---` zincir birleştirme (düşük-değerli
     ExceptionDispatchInfo/TaskAwaiter frame'lerini ayıkla)
   - Özet: exception tipi + mesaj + en üst kaynak-kod frame'i + tekrar sayımı
   - UI: "Çökme Günlüğü" sekmesi (satır listesi, demystified trace, arama)
2. **Analiz hattı hata mesajları:** analiz modüllerinin döndüğü `error` alanlarını
   tek satır "ne oldu + neden + ne yapmalı" zincirine çeviren yardımcı
   (`demystifyAnalysisError`) — rapor sekmesinde uyarı satırları bu formatta.

**Yapılacak (CAPABILITIES D-6):** `src/lib/analysis/crashlog.ts` + API + UI.
Effort: düşük-orta. Lisans: Apache-2.0.
**DURUM 0.7.0:** TAMAMLANDI (bkz. CAPABILITIES 1.34: .NET/Mono stack demystify —
async/iterator/lambda/local-function/generics çözümleme + `--- End of stack trace
---` zincir birleştirme + Unity player.log/crash log gösterici + "Çökme" sekmesi;
faz 2 hata-mesaj-zinciri `demystifyAnalysisError` + rapor uyarıları dahil).
Bu depo için açık madde KALMADI.

---

## Karar tablosu (özet)

| # | Depo | Lisans | Faz 1 teslim | D-kodu |
|---|---|---|---|---|
| 1 | TextureDecoder | MIT | BC1/3/4/5 + ETC1/2 çözücü, DDS/KTX/PVR/ASTC tanıma, PNG önizleme | D-1 |
| 2 | zydis | MIT | TS disasm uzantısı (VEX uzunluk); faz 2 C++ vendoring | D-2 |
| 3 | UAssetAPI | MIT | Import/Export + property ağacı + JSON (B-8 web karşılığı) | D-3 |
| 4 | Snooper/CUE4Parse | GPL-3 (kod yok) | pak directory index + AES index + (ileride) mesh | D-4 |
| 5 | EpicManifestParser | MIT | Epic .manifest + Steam .acf (vdf) + GOG JSON + BuildManifest.xml | D-5 |
| 6 | Ben.Demystifier | Apache-2.0 | .NET stack demystify (player.log) + hata mesajı zinciri | D-6 |

## Yasal not

Tüm entegrasyonlar "format bilgisi + davranış referansı" temelinde **kendi**
uygulamamızdır; GPL-3 kod (Snooper) vendoring yapılmaz. Formatlar kamuya açık
belgelerden (Intel SDM, UE kaynak erişimi, bcdec MIT, Valve VDF dokümantasyonu)
doğrulanır. Kullanım yalnızca sahip olunan/yetkili yazılımın çevrimdışı analizi.
