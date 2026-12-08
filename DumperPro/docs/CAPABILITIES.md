# DumperPro - Tam Yetenek Listesi (Yapilanlar / Yapilacaklar)

Bu dokuman projenin o anki durumunu "yapilanlar" ve "yapilacaklar" olarak
ayrintili listeler. Lisans/etik sinirlari icin README DISCLAIMER'a bakiniz.

---

## 1. YAPILANLAR (calisan yetenekler)

### 1.1 Cekirdek Dumping (Modul 1)
- Canli proses erisimi: `--process <Ad>.exe` (substring, buyuk/kucuk harf
  duyarsiz) ve `--pid <pid>`; OpenProcess + ReadProcessMemory tabanli
  (`src/core/ProcessReader.cpp`)
- Kernel destekli okuma: `--kernel` bayragi, istemci tarafi tamamlanmis
  (`src/core/KernelReader.cpp`), WDK referans surucusu + kurulum/guvenlik
  notlari (`docs/KERNEL.md`) - korumali prosesler icin
- Dosya modu: `--file` ile diskteki PE imajinin tam analizi (VA->RVA->file
  offset cevirimi, bss/bolum bosluklarina sifir doldurma - `FileReader.cpp`)
- PE cozumleme: PE32/PE32+, bolumler, export tablosu, UE surum stringleri
  (`src/core/PEFile.cpp`, windows.h'siz portable)
- Cikti dosyalari: `Names.txt`, `Objects.txt`, `SDK/<Pkg>_classes.h|_structs.h|
  _enums.h`, `SDK/SDK.hpp`, `signatures.txt`, `<Oyun>_sigs.txt`, `offsets.txt`,
  `vtable_funcs.txt`, `funcs.txt`

### 1.2 Signature System (Modul 2)
- Desen (pattern) tarama + dogrulama: `48 8B 05 ?? ?? ?? ??` bicimi, jokerli
  desenler, dogrulanmis hitler (`src/sig/SigFinder.cpp`)
- Ana imza + 16 bayt genisletilmis baglam imzasi; `games.ini`'ye geri
  yazilabilir (`<Oyun>_sigs.txt`)
- Hedef fonksiyonlar: `UObject::ProcessEvent`, `UGameViewportClient::PostRender`,
  `UNetDriver::ProcessRemoteFunction`
- Statik PE yuklemelerinde imza ADAYLARI (web + serve modunda RVA/VA ile)

### 1.3 Configuration (Modul 3)
- `games.ini`: derleme gerektirmeden oyuna ozel offsetler; dosya ici
  (noktali anahtarlar) ve bolum tabanli profile destegi
- 8 yerlesik profil: UE4 4.20-4.27 + UE5 5.0-5.3; modul icine gomulu surum
  stringi (`"Release-4.27"`) otomatik tanima
- Oncelik sirasi: games.ini (authoritative) -> yerlesik profil -> varsayilanlar;
  ini asla otomatik uzerine yazilmaz

### 1.4 UE5 Support (Modul 4)
- FNamePool (UE4.23+ / UE5): 2 baytlik giris header'lari, degisken uzunluk,
  64KB chunk, FName Number +0x4, UTF-16 genis adlar
- Eski TNameEntryArray (4.20-4.22) geri donusumu
- Nesne dizisi oto-algila: UE5 chunk 65536, UE4 stride 0x18/chunk 0x2800
  adaylari; katilim oylamasi ile secim
- Built-in profil tablosu UE5.4/5.5/5.6 satirlarini icerir (0.5.5); bu
  surumler FUObjectArray/FNamePool duzenini UE5.3 modeliyle paylasir,
  OffsetProbe dogrulamasi + games.ini override hattıyla desteklenir

### 1.5 UX (Modul 5)
- Ilerleme cubuklari: `[####....] 45.2% | ETA 12s` (`src/utils/Progress.cpp`)
- Hata mesajlarina eyleme gecirilebilir `Hint:` satirlari (orn. games.ini
  ekleme talimati)
- Renkli banner/log katmani (`Logger.cpp`), `--verbose` ayrinti modu
- Web panelinde ayni deneyimin tarayici versiyonu (asagiya bakin)

### 1.6 VTable Function Resolver (Modul 6)
- Sabit slot varsayimi YOK: yedekli byte parmak izi taramasi + MSVC
  adjustor/thunk cozumleme + coklu vtable oylama, minIndex guven esigi
- Sonucta kaynak etiketi: `[vtable>pattern]`, `[vtable]`, `[pattern]`

### 1.7 Runtime Offset Discovery (Modul 7)
- Kucuk orneklemle alan oylama (<=400 canli nesne), %65 guven esigi - esigi
  gecemeyen alan atanmaz, uyari listesine dusar
- `games.ini` degerleri her zaman probe'un uzerindedir

### 1.8 Online Dosya Analizi (YENI - bu donem eklendi)
Web panel (Next.js):
- exe/dll/sys/apk/so/dex/zip/pak/obb yukleme (surukle-birak, 300 MB)
- PE: bolumler+entropy, import/export, data dirs, PDB, DEP/ASLR/CFG,
  UE surum stringleri, GObjects/GNames/GWorld/ProcessEvent imza ADAYLARI
- APK: binary AXML manifest (paket adi/versiyon/SDK), ABI'ler, DEX sayimi,
  UE .pak listesi, notable dosyalar (global-metadata.dat, unityplayer, .obb),
  icindeki `.so`leri tek tikla cikarip ayr analize gonderme
- ZIP/OBB: kayit + dizin gruplari
- ELF: mimari/bolum tablosu, UE stringleri
- DEX (tek basina yukleme): header sayimlari, adler32 dogrulamasi, MUTF-8
  string havuzu, paket istatistikleri, motor ipuclari (com.epicgames,
  com.unity3d, il2cpp)
- Motor/guvenlik taramasi: UE4/UE5/Unity/Godot/Source/CryEngine/Frostbite;
  EAC/BattlEye/Ricochet/VAC/Vanguard; Steam/Denuvo/EOS; VMProtect/Themida/UPX
- 0.7.0 sekmeleri (6-depo entegrasyonu, bkz. 1.34): "Doku" (DDS/KTX/KTX2/PVR/ASTC
  cozucu + PNG onizleme + kanal izolasyonu), "Asset Derinligi" (uasset/umap
  import/export + property agaci), "Magaza Manifestolari" (Epic/Steam/GOG),
  "Cokme Gunlugu" (.NET demystify) + pak v10/v11 derin dizin indexi
  (FModel hizasi; AES anahtar girdisi) + rapor "Kismi parse uyarilari"
  satirlarinin "ne oldu - neden - ne yapmali" zinciri
- 0.7.4 "Mesh" sekmesi (6-depo entegrasyonu D-4 faz 3, bkz. 1.38): UE StaticMesh
  WebGL onizleme (three.js: orbit/wireframe/bolum gorunurlugu) + GLB (binary
  glTF 2.0) / OBJ disa aktarim + LOD/bolum tablolari (.uasset + kardes .uexp
  birlesik akis; UE4.13-UE5.x yeni/eski format)
- Turkce TXT rapor + games.ini taslagi + JSON indirme; yukleme gecmisi
  (SQLite/Prisma); API: /api/upload, /api/uploads[...], extract, report,
  /api/download

DumperPro.exe (C++ tarafi, YENI):
- `--serve [port]`: yerlesik HTTP sunucu ile online yukleme modu (default
  127.0.0.1:8420); gomulu surukle-birak sayfasi; rapor diske + tarayiciya;
  **thread havuzu ile eszamanli analiz (en fazla 4 istemci)**
- `--file` PE olmayan dosyalari `StaticAnalyzer` hattina yonlendirir
  (apk/zip/so/dex/il2cpp/vdex/oat -> `analysis_report.txt` + IL2CPP ciktilari)
- Portable ZIP okuyucu: EOCD/ZIP64 + STORE/DEFLATE (el yazimi RFC 1951
  decoder, zip-bomb limiti)
- Portable ELF (32/64, LE/BE) + DEX cozumleyici; UE surum string tarayici
- Yukardaki tum C++ dosyalari Linux g++ ile derlenip ornek dosyalarla test
  edildi (bkz. docs/ONLINE.md Dogrulama bolumu)

### 1.9 IL2CPP modu (YENI - Il2CppDumper kaynaklarina karsi dogrulanmis)
- `--file global-metadata.dat` veya APK icerisinden otomatik tespit:
  metadata surumleri 16..31 (v24.1/24.2 alt-surum sezgileri dahil)
- Header (offset,size) cift sirasi MetadataClass.cs'den birebir;
  sanity 0xFAB11BAF kati dogrulama
- Ciktilar: `il2cpp_report.txt` (Turkce ozet), `il2cpp_dump.cs`
  (namespace/kind/alan/metod/param iskeleti + token/slot),
  `il2cpp_metadata.json` (makine-okur sema), `il2cpp_stringliterals.txt`
- Tip tespiti: class/struct/enum/interface (bitfield + TypeAttributes),
  static/virtual/abstract/private-protected-internal modifier'lar
- Unity surum tahmini (metadata surumu -> yaklasik Unity araligi, raporda
  "yaklasik" olarak isaretli)
- Metadata-yalniz siniri KALDIRILDI: binary eslestirmesi (1.13) ile
  Il2CppType tablosu ve metod native adresleri de cozuluyor

### 1.10 ART konteynerleri: OAT / VDEX / CDEX (YENI)
- `--file base.vdex|base.odex|base.oat`: temel header dogrulamasi
- VDEX 006/010/019/021 header struct'lari vdexExtractor'dan birebir;
  API eslemesi kaynaktan dogrulandi (006->API 26, 010->API 27,
  019->API 28, 021->API 29)
- OAT: magic `art\n` + surum + checksum + dex_file_count + executable_offset
  + key/value store ornekleri (dex2oat-cmdline, image-location)
- Taninmayan surumlerde uyari; sessiz tahmin yok

### 1.11 JSON ciktilari (YENI)
- `--json` bayragi: canli modda `names.json` + `objects.json`; statik modda
  `analysis_report.json`; IL2CPP ciktilarinda `il2cpp_metadata.json`
- serve modunda her yukleme icin `_report.json` otomatik yazilir

### 1.13 IL2CPP binary eslestirmesi (YENI - Il2CppDumper'in "ikinci yarisi", TAMAMLANDI)
- `--file GameAssembly.dll --metadata global-metadata.dat` veya
  `--file libil2cpp.so --metadata global-metadata.dat`; APK icinde metadata +
  libil2cpp.so birlikte ise OTOMATIK es cifti taramasi (ABI onceligi:
  arm64-v8a > x86_64 > armeabi-v7a)
- `src/il2cpp/Il2CppBinary.cpp`: Il2CppCodeGenModule taramasi (v24.1+,
  moduleName string xref + methodPointerCount/methodPointers dogrulama) ve
  flat methodPointers taramasi (v16-24.0, count == metod sayisi + exec orani)
- Metod native adresleri: token RID -> methodPointers[RID-1]; RVA/VA/dosya
  ofseti + ELF relocation etiketi
- MetadataRegistration taramasi: typesCount orneklem dogrulamasi +
  fieldOffsetsCount == tip sayisi GUCKU kontrolu
- Il2CppType isim cozumu: CLASS/VALUETYPE (Il2CppClass name/namespaze,
  v<23'te klassIndex), GENERICINST (Il2CppGenericClass + Il2CppGenericInst
  argumanlari), SZARRAY/PTR/ARRAY/BYREF/VAR/MVAR - rekursif, dongu korumali
- Alan ofsetleri (fieldOffsets) dump.cs yorumlarinda ("// 0x10")
- ELF PIE destegi: SHT_RELA RELATIVE relocation'lari (x86-64 8, AArch64
  1027, RISC-V 3); PE tarafinda ImageBase normalizasyonu
- Ciktilar: `il2cpp_dump.cs` (gercek tipler + "// RVA: .. Offset: .. VA: .."),
  `il2cpp_methodaddresses.txt`, `il2cpp_script.json` (Il2CppDumper uyumlu
  ScriptMethod semasi), `il2cpp_binary_report.txt`

### 1.14 Live hex/byte/code/binary/AOB view-editor-save (YENI - TAMAMLANDI)
- `src/hex/HexTool.cpp` + `--hex` CLI modu; kaynak: dosya (--file) veya
  canli proses modul bolgesi (--process/--pid [--module])
- View: `--hex-view` (offset + hex + ASCII klasik tablo), `--hex-code`
  (x86/x64 kaba ayristirici: uzunluk cozumu tum yaygin opkodlar icin dogru,
  rip-goreli hedef VA, call/jmp/jcc hedefleri; bilinmeyende db fallback -
  tam ayristirici DEGIL, belgeli sinir), `--hex-binary` (bit duzeyi)
- Search: `--hex-search` jokerli AOB ("48 8B 05 ?? ?? ?? ??"), bosluksuz
  hex ("488B05????????"), "text:..." ASCII; memchr-cephe hizli tarama
- Edit: `--hex-patch "0x1000=90 E9"` (coklu, ';' ile) - undo yigini, aralik
  disi reddi; canli modda `--hex-live` ile IMemoryReader::Write uygulanir
- Save: `--hex-save <dosya>` yamali kopyayi YENI dosyaya yazar (orijinal
  korunur); yamalar kaydedilmeden kalirsa arac uyari verir
- ONEMLI NOTLAR: canli yama yalnizca sahibi olunan/analiz yetkili tek
  oyunculu hedefler icin; KernelReader yazmayi desteklemez (read-only)

### 1.15 Dokumanlar
- `README.md` (DISCLAIMER dahil), `docs/KERNEL.md`, `docs/REFERENCES.md`
  (9 referans aracin karsilastirmali incelemesi + 13. bolum uc-arac parite
tablosu), `docs/ALGORITHM.md`,
  `docs/ONLINE.md` (online analiz sistemi), `docs/IL2CPP.md` (IL2CPP/ART
  modulleri), bu dokuman

### 1.16 Yeni arama/cikarma veri tipleri (bu donem eklendi)

PE tarafina (src/core/PEFile.*) 7 yeni veri tipi eklendi:
- **Debug directory + CodeView (RSDS/NB10/NB11/MISC)**: `DebugDirectory()` -
  PDB yolu, GUID, age. Unity/UE player ornekleyicisinde tam dogrulandi
  (ROB_RUN.exe: WindowsPlayer_player_Master_il2cpp_x64.pdb, GUID + age +
  "Unity (IL2CPP)" guclu motor tespiti PDB yoluyla).
- **Import tablosu (IAT)**: `Imports()` - DLL listesi + fonksiyon adlari
  (OriginalFirstThunk/FirstThunk, ordinal destegi; cap 256 DLL / 128 fn).
  Anti-cheat/motor/gfx DLL tespiti buradan beslenir.
- **Resource: VS_VERSIONINFO**: `VersionResource()` - FileVersion/
  ProductVersion (VS_FIXEDFILEINFO) + CompanyName/ProductName/
  FileDescription/InternalName/OriginalFilename/LegalCopyright.
- **Rich Header**: `RichHeader()` - MSVC toolchain parmak izi (DanS/Rich
  XOR; compiler/linker prodId+build+count).
- **TLS callbacks**: `TlsCallbacks()` - main-oncesi calisan callback'ler
  (anti-tamper gostergesi), bolum adi cozumlu.
- **Bolum entropisi**: `SectionEntropy()` - Shannon entropisi (1 MiB
  orneklem); >= 7.2 "paketlenmis suphe" + packer ipucu (VMProtect/Themida/
  UPX/ASPack/Enigma bolum adlari).
- **MSVC RTTI taramasi**: `RttiClasses()` - tek gecisli COL->TypeDescriptor
  esleştirme (x64 self-referans dogrulamali), demangle (class/struct/enum/
  const/template + namespace ters cevirme), CHD numBases. UE olmayan C++
  oyunlarinda sinif isimleri + vtable baglantisi (colRva) saglar.

Dosya formati tarafina yeni tip eklendi:
- **Mach-O 32/64 + FAT universal binary** (yeni modul `src/file/MachO.*`):
  MH_MAGIC(_64)/MH_CIGAM(64) LE+BE, FAT (CafeBabe, Java class ayrimi),
  LC_SEGMENT(64)+bolumler, LC_UUID, LC_MAIN entry, LC_BUILD_VERSION
  (platform/minos/sdk/tool'lar), LC_VERSION_MIN_*, LC_SOURCE_VERSION,
  LC_SYMTAB sayimi, LC_DYLD_INFO(_ONLY) export trie yuruyusu (visited-set
  dongu korumali), LC_LOAD/WEAK/REEXPORT_DYLIB kutuphaneler.
  iOS/macOS oyunlari artik statik taramaya dahil.

UniFormat genisletmesi (src/file/UniFormat.*):
- **ELF dynamic symbols (.dynsym/.dynstr)**: `ParseElfDynSym()` - GLOBAL/
  WEAK FUNC/OBJECT sembolleri (JNI_OnLoad + il2cpp_* API ipuclari dahil).
- **DEX string havuzu (MUTF-8)**: `ParseDexStrings()` - uleb128 +
  string_data_item cozumu, paket/motor ipuclari (com.*, unity, unreal,
  epicgames, tencent...). Surrogate ciftleri birlestirilir.
- `SniffMagic` artik "macho" / "macho-fat" donduruyor.

StaticAnalyzer genisletmesi (src/file/StaticAnalyzer.*):
- **UTF-16LE genel string taramasi**: `ExtractWideStrings()` - Windows
  genis stringleri (api-ms-win-* dll'leri, gun/ay adlari, tarih formatlari
  ROB_RUN.exe'de dogrulandi); kalite filtresi (%70 alfanumerik).
- **Guvenlik/koruma ipuclari**: EasyAntiCheat/BattlEye/Vanguard/Steam/
  Denuvo/EOS + DirectX/Vulkan/OpenGL + packer bolumleri tespiti.
- PDB yolundan guclu motor tespiti (dusuk-guven string tahminini ezer).
- `BuildJsonReport` yeni alanlar: pdb, imports, versionResource,
  richHeader, tlsCallbacks, sectionEntropy, rtti, wideStrings, elfDynsym,
  dexStrings, macho (summary/fatArchs/exports/linkedLibs), securityHints.

HexTool arama tipi genislemesi (src/hex/HexTool.cpp):
- `text16:...` - UTF-16LE sorgu (Unity prefs anahtarlari / UE config
  yollari icin); "text:" ASCII davranisi degismedi.

Performans duzeltmesi: VS_VERSIONINFO UTF-16 anahtar aramasi O(n^2)'den
tek gecise indirildi (Dumper-7.dll 1.5 MB analiz: kilitlenme -> <40 ms).

Dogrulama (sentetik + gercek ornekleyiciler):
- ROB_RUN.exe (Unity 6000.3.18 player): PDB+GUID, import, VERSIONINFO,
  Rich, entropy, RTTI (std::exception hiyerarsisi), UTF-16 stringler.
- Dumper-7.dll: 14 DLL import, wide string; analiz < 40 ms.
- testlib.so (g++): 9 dynsym + JNI_OnLoad ipucu.
- test_macho64 / test_macho_fat (python uretici): segment/bolum/UUID/
  build/main/source/dylib + export trie (3 export) + FAT 2 arch.
- test_classes.dex: 6 string, com/unity ipuclari.
- test_rtti.exe (python uretici): 2 RTTI sinifi + RSDS PDB okuma.

### 1.17 APK manifest: AXML agac modeli (YENI - TAMAMLANDI)

Yeni modul `src/file/AXml.*` - Android binary XML (AndroidManifest.xml)
artik **gercek AOSP agac modeliyle** (frameworks/base ResourceTypes.h)
cozuluyor; artık sadece varlik dogrulamasi degil:
- Chunk yuruyusu: RES_XML_TYPE (0x0003) + string havuzu (0x0001) +
  kaynak haritasi (0x0180) + START/END_NAMESPACE + START/END_ELEMENT +
  CDATA; RES_NULL/ bilinmeyen chunk'lar `size` ile atlanir.
- String havuzu: UTF-16 (varint, 0x8000 uzatmali) ve UTF-8 (u16len->u8len
  cift varint) modlari; AOSP string8At sirasi birebir (AOSP kaynagindan
  dogrulandi), gecersiz indeks -> bos string, crash yok.
- Agac modeli: explicit stack ile element agaci + namespace kapsam yigini;
  END_ELEMENT eslesme kontrolu, EOF'ta acik etiket kontrolu -> "dengeli /
  dengesiz" raporu. Attribut display `prefix:isim` (namespace kapsamina
  gore) + kaynak haritasindan android resource ID.
- Res_value gosterimi (AOSP print_complex/TypedValue.complexToFloat
  birebir; bit duzeni AOSP kaynagindan dogrulandi): REFERENCE/ATTRIBUTE/
  STRING/FLOAT/DIMENSION (mantissa<<8, radix bits 4-7, birim LOW nibble,
  RADIX_MULTS 1/2^8..1/2^31; px/dip/sp/pt/in/mm)/FRACTION (0.5 -> "%50")/
  DYNAMIC_REFERENCE/INT_DEC/INT_HEX/INT_BOOLEAN.
- Semantik cikarim: paket, versionCode/versionName, min/target/compile
  SDK, izinler (tekillestirilmis), bilesen sayilari (activity/service/
  receiver/provider), LAUNCHER activity (intent-filter MAIN+LAUNCHER),
  application label/debuggable/extractNativeLibs, meta-data listesi.
- Motor ipucu: paket/bilesen adlarindan Unity/UE (yalniz bos alani doldurur).
- Guard'lar: 64 MB manifest, 100k string, 4096 ozellik/element, derinlik 64;
  bozuk manifest analizi durdurmaz (Turkish hata + rapor devam eder).
- Dogrulama: python uretici `tests/axml_manifest_gen.py` -> UTF-8 + UTF-16
  havuzlu, tipli degerlerin TAMAMI (dimension/fraction dahil gercek bit
  duzeniyle), non-ASCII string (u16len!=u8len varint sirasi testi),
  kaynak haritasi, bozuk/truncated APK varyantlari; 4 APK uzerinden
  CLI e2e: alanlar eslesiyor, bozuk dosyada "cozumlenemedi" + exit 0.

### 1.18 Hex Duzenleyici: tarayici tabanli GUI (--serve entegrasyonu - YENI - TAMAMLANDI)

`--hex` CLI zaten tam calisir durumdaydi; bu turde ayni yetenekler `--serve`
gomulu sayfasina tasinadi (kaynak: roadmap 2.1 maddesi):
- Yeni REST endpoint'leri (HttpServer): POST /api/hex/open (dosya YADA canli
  pid+module), GET /api/hex/view (hexdump satirlari), GET /api/hex/search
  (aob/text/text16/f32/i32 - HexTool::ParseQuery semantigi aynen),
  POST /api/hex/patch, POST /api/hex/save, POST /api/hex/close
- Tek mutex-korumali oturum; dosya oturumunda yamalar yalnizca bellekte,
  kaynak dosya asla degismez (Kaydet ile yamali kopya); yol guvenligi:
  `..` reddi, klasor reddi, 256 MB dosya capi, 4096 bayt yama capi, 64 satir
  gorunum capi, 200 hit capi
- Canli (Windows): open cagrisinda acik "write":true olmadan yama 403;
  apply:true + write:true ikisi birlikte istenir; Linux'ta canli yollar
  /api/dump ile ayni sekilde zarif 400 doner (derleme #ifdef _WIN32)
- Gomulu sayfaya "Hex Duzenleyici" bolumu: dosya/canli acma, monospace
  hex tablosu, arama (hit'e tiklayinca gorunum adresi gider), yama,
  kaydet, oturum kapat; hatasiz fetch/try-catch, harici bagimlilik yok
- Dogrulama (Linux e2e): sentetik 1 MB dosyada ac/goruntule/ara/yama/kaydet
  akisi; yamali kopya yalnizca 3 bayt farkli, kaynak dosya md5 dogrulandi
  degismedi; gecersiz adres/hex/yol/klasor 400'leri; canli acma Linux'ta
  zarif 400; /health, ana sayfa, /api/processes, /api/dump regresyonlari
  temiz; HttpServer.cpp -Wall -Wextra tekil denetim 0 yeni uyari

### 1.19 Sekil dogrulayicilar: GWorld/GEngine/GInstance (patternsleuth-tipi - YENI - TAMAMLANDI)

REFERENCES.md 12.3 maddesi: SigFinder'a genel `ShapeSpec` + `HeuristicScan_Shape`
motoru eklendi (eski GWorld ozel yolu ayni motoru kullanir):
- Dogrulayicilar (maliyet sirasiyla): sinif ad eslesmesi -> Super zinciri yuruyusu
  (stSuperOff, derinlik 16, heap+gecerli ad; GameEngine icin "Engine" ipucu) ->
  Outer zinciri makullugu (8 seviye, null sonlanabilir) -> UWorld icin slot
  penceresi [obj+0x28,0x180): PersistentLevel adayinin sinif adi "Level"
  (offset tablosu YOK, sekil tabanli - patternsleuth semantigi)
- Oylama: her adayin data-bolumundeki farkli slot sayisi oyu; en cok oyu alan
  aday yalniz katilisi (2-3 esit oy red) veya tek adaysa kabul edilir; 4+
  aday = "belirsiz, red edildi" (eski davranis korunur)
- FindGEngine (GameEngine+Engine zinkiri) ve FindGInstance (GameInstance+outer)
  yeni bulucular; main.cpp GWorld bloguna siglandi, sigs.txt ciktilarina
  GEngine/GInstance satirlari eklendi (primary + extended desen dahil)
- Dogrulama: python sentez fixture `tests/sig_shape_fixture.py` (min-x64-PE +
  FNamePool + sahte UObject grafi) + `tests/sig_shape_harness.cpp` (gercek
  SigFinder/NameArray/PEFile hattini surer, CMake hedefinde DEGIL, manuel g++
  komutu basliginda): World/GEngine/GInstance dogru VA + oy/kanit ozetleri;
  decoy (Level'siz World) oylamada eleniyor; 4-esit-aday belirsizlik varyanti
  temiz red; regresyonlar temiz (11 profil, AXML e2e)

### 1.20 CDO varsayilan deger cikarimi (ClassDefaultObject scraping - YENI - TAMAMLANDI)

REFERENCES.md 12.4 maddesi: ClassDefaultObject icerikleri artik SDK'ya tasiyor:
- Yeni modul `src/dump/CdoScraper.*`: GObjects yuruyusu -> UClass filtresi ->
  CDO dogrulamasi (kCDOFlag + CDO->Class == UClass; eslesmeyen "cdo_eslesmedi",
  yoksa "cdo_yok") -> uyelik basina tipli deger cikarimi (DataType::Decode
  yeniden kullanilir; bool ByteMask/FieldMask bit cikarma, FName names
  cozumu, enum uye adi esleme, ObjectProperty referans Class'Path' stili)
- Makul olmayan deger uyarilari: NaN/inf float, sointu desenler (0xCCCCCCCC),
  propsSize tasmasi - yanlis member offset dogrulama sinyali olarak raporlanir
- Ciktilar: `<game>_defaults.txt` (insan-okur, sinif basina uyelik satirlari +
  atlanan sinif ozeti) + `<game>_defaults.json` (makine-okur, dumperpro-cdo-
  defaults v1); SDK header'larina sinif basina en fazla 3 `// default: Uye =
  deger` yorumu (additive)
- Sifir-maliyet basarisizlik: hicbir CDO cozulemezse dosya YAZILMAZ (bos
  sidecar yok), Info logu yeter; result.json artifact listesine kayit
- Dogrulama: python sentez fixture `tests/cdo_fixture.py` (GObjects chunked +
  FField-model UClass + CDO'lar + UEnum; ayirici degerler 42/3.75/bit-true/
  FName/enum=Blue) + `tests/cdo_harness.cpp` (gercek FileReader/NameArray/
  ObjectArray/CdoScraper/SDKGenerator hatti, CMake disi manuel g++): 53/53
  PASS - degerler bit-dogru, NaN/sointu uyarilari, cdo_eslesmedi atlamalari,
  JSON parse OK, SDK header'da `// default: Health = 42` goruldu; main.cpp
  e2e (temp profil) result.json artifacts listesini dogruladi

### 1.21 Blueprint yuzey taramasi (shallow pass - YENI - TAMAMLANDI)

REFERENCES.md 12.5'in "shallow pass (flag + isim duzeyi)" hedefi; bytecode ve
node graf acikca kapsam disi (txt basliginda "sonraki adim" notu var):
- Yeni modul `src/dump/BpScanner.*`: GObjects yuruyusu -> IsClassObj ->
  ClassFlags BICIM taramasi: sinif nesnesinin ilk 0x100 bayti 4 hizali u32;
  UObject basligi (0x00-0x2F) taranmaz; CLASS_CompiledFromBlueprint biti
  aday olarak toplanir, tercih >= UE4.25+ bolgesi; "_C" son eki YALNIZCA
  ikincil kanit (tek basina tespit degildir - sahte-pozitif fixture'i var)
- BP fonksiyonlari: fnFlagsOff=0x3C flag'leri - FUNC_BlueprintCallable/
  Pure/Event (Dumper-7 EFunctionFlags; degerler UAssetAPI Flags.cs +
  UnrealMappingsDumper unrealEnums.h'dan birebir dogrulandi:
  0x04000000/0x08000000/0x10000000)
- Cikti: `<game>_blueprints.txt` (ozet + sinif basina fonksiyon satirlari
  [Callable|Pure|Event|Native]) + SDK header marker'i `// Blueprint
  uretimi (BP fonksiyon: N)` + fonksiyon satirlarina `// BP:` on eki;
  result.json artifacts'a kayit; BP sinif yoksa dosya yazilmaz
- Dogrulama: python sentez fixture `tests/bp_fixture.py` (4 senaryo: BP
  uretimli sinif + 4 fonksiyon, natif sinif, ad _C ama flags'siz sinif,
  header dekoysi) + `tests/bp_harness.cpp` (gercek hatt, CMake disi):
  TUM dogrulamalar PASS - 1 BP sinif, 2 Callable/1 Pure/1 Callable+Native,
  natif ve sahte-_C raporlanmadi, header dekoysu atlandi, SDK marker'leri;
  gercginlik: cdo/sig harnesleri PASS, 11 profil, AXML e2e

### 1.22 Dummy DLL uretimi: gercin ECMA-335 assembly yazicisi (YENI - TAMAMLANDI)

Il2CppDumper'in DummyDll cikti paritesi dnlib ile yapiliyordu; DumperPro artik
ayni isi SAF C++ ile yapiyor (RESEARCH.md 3 asamali planin uygulanmasi):
- Yeni modul `src/il2cpp/AsmWriter.*`: image basina GERCEK yuklenebilir
  .NET assembly (PE32 I386 + CLI header 0x48 ILONLY + BSJB v4.0.30319 +
  #~ / #Strings / #US / #GUID / #Blob) yaziyor; dnSpy/ILSpy/
  System.Reflection.Metadata ile acilir - derleme GEREKMEZ.
- Il2CppType tablosu flatten cozumu: `Il2CppBinaryMatch::ResolveTypeTable`
  (Il2ResolvedType: kind/byref/pinned/inner/defIndex/name; v<23 dogrudan
  TypeDefinitionIndex, v23+ Il2CppClass name/ns -> meta eslemesi).
- Il2Metadata'ya fieldDefaultValues parse'i eklendi (il2cpp_field_default_value
  12B x ve fieldAndParamDefData blob'u, cap 16 MB) - enum sabitleri artik
  Constant tablosunda GERCEK degerlerle yaziliyor (metadata-yalniz modda
  yazilmaz - sessiz tahmin yok).
- Tablolar (v2): Module/TypeRef/TypeDef/Field/MethodDef/Param/
  InterfaceImpl/MemberRef/Constant/CustomAttribute/EventMap/Event/
  PropertyMap/Property/MethodSemantics/AssemblyRef/GenericParam; coded index
  genislikleri satir/heap sayilarindan iki gecisli hesap. SortedMask:
  InterfaceImpl(Class)/EventMap(Parent)/PropertyMap(Parent)/
  MethodSemantics(Association)/GenericParam(Owner) sirali yazilir.
  **v2 tablo kaynaklari (metadata parse uzatmasi):** interfaces (TypeIndex[]),
  properties (20B v24.1+/24B v<=24.0; token 0x54-onyuz dogrulamali),
  events (24B/28B; 0x14-onyuz), genericContainers (12B) + genericParameters
  (16B; VAR/MVAR ordinal kaynagi; container sahibi post-pass ile tip/metod
  eslesmesinden kesinlesir).
- Property/Event: PropertyMap/Property (getter donus tipi imzasi; il2cpp
  property def param tasimaz - indexed property param'lari yazilmaz, belgeli)
  + EventMap/Event (EventType binary Il2CppType'tan DefOrRef; cozulemezse
  null coded) + MethodSemantics (Getter/Setter/AddOn/RemoveOn/Fire;
  HasSemantics coded Property=0/Event=1).
- GenericParam: tip + metod seviyesi; Owner TypeOrMethodDef coded
  (TypeDef=0/MethodDef=1), Owner+num'a gore sirali; VAR/MVAR imzalariyla
  birlikte generic sinif/metodlar dnSpy'da dogru gorunur.
- Imzalar: primitive (0x01..0x0E/0x16/0x18/0x19/0x1C), PTR, SZARRAY, BYREF,
  PINNED, CLASS/VALUETYPE (TypeDefOrRef coded, compressed) birebir;
  **v2 (0.6.5):** GENERICINST gercek imzasi (acik tip TypeDefOrRef +
  GENRICINST 0x0A + argumanlar), VAR(0x13)/MVAR(0x1E) ordinal imzalari
  (il2cpp VAR data genericParameters TABLO INDEXIDIR; ordinal
  genericParameters[idx].num'dan), ARRAY(0x14) imzasi (rank + sabit
  boyutlar + alt sinirlar; negatif loBound'da boyut bilgisi dusurulur);
  FNPTR System.Object fallback (belgeli - il2cpp fnptr data semasi
  belgelenmemis).
- Attribute'lar: her DLL'e Il2CppDummyDll namespace'inde Address/Token/
  FieldOffset (Il2CppDumper semasiyla ayni adlar/alanlar); CustomAttribute
  blob (Prolog 0x0001 + SerString fixed args + NumNamed 0); metod [Token] +
  adres varsa [Address(RVA,Offset,VA)], alan [Token] + fieldOffsets varsa
  [FieldOffset], tip [Token]. il2cpp metadata'da FieldAttributes olmadigindan
  alanlar public (0x0006), enum'ta value__ 0x1806 / sabitler 0x0056
  (Il2CppDumper davranisiyla uyumlu, belgeli varsayilan).
- IL govdele: metodlar 2 bayt ret-stub; attribute ctor'lar
  ldarg.0/call System.Attribute::.ctor/ret (MemberRef); abstract RVA 0.
- <Module> ilk TypeDef + on-RID kaydi (ilerli referanslar - or. Spawn ->
  Weapon - dogru TypeDef coded'u cozer); cross-image tipler AssemblyRef +
  TypeRef; System.* mscorlib scope.
- Deterministik MVID (FNV-1a + xorshift64, RFC4122 v4) - ayni metadata ->
  ayni DLL (test kolayligi).
- Cikti: `DummyDll/<Image>.dll` (tipi olmayan image'ler atlanir; Il2CppType
  tablosu cozulemezse tum yazim atlanir - Log uyari, kaynak stub'lar yine
  yazilir). result.json artifacts listesine "DummyDll" eklendi.
- Dogrulama: sentez fixture `tests/il2cpp_fixture.py` (metadata v27 +
  x86-64 ELF64 sentez binary: CodeGenModule + MetadataRegistration
  0x30/0x38/0x50/0x58 + Il2CppType tablosu + fieldOffsets + **v2: generic
  sinif Container`1 (VAR + metod MVAR + generic metod), GENERICINST
  Container`1<I4>, ARRAY R4 rank 2 + bounds, interface IThing + InterfaceImpl,
  property Health (get/set), event Hit (add/remove)**) + bagimsiz
  Python okuyucu `tests/asmwriter_verify.py` (PE/CLI/BSJB/#~ satir akisi,
  coded genislikler yazicidan BAGIMSIZ hesap, tablo icerikleri, CA blob
  parse, Constant degerleri, IL govde, MVID, **v2: imza bayt kontroleri
  (GENERICINST/VAR/MVAR/ARRAY ham blob), InterfaceImpl/GenericParam/
  Property/Event/MethodSemantics satir icerikleri, SortedMask**):
  **248/248 PASS**.
  Regresyonlar: sig_shape 2/2, cdo harness, bp harness, fn harness,
  rsp fixture (exit 0), pak fixture 62/62, AXML e2e temiz (tam binary
  Linux derlemesiyle).
- Sinirlar (v2 sonrasi): FNPTR Object imzali; property sig param tipleri
  yok; indexed property param'lari yok; MethodSpec tablosu yazilmaz
  (generic metod CAGRILARI - tanimlari GenericParam ile yazilir; binary
  methodSpecs taramasi script.json/icin mevcut); Windows'ta dnSpy/ILSpy
  acilisi kullanici dogrulamasidir.

### 1.23 ELF canli destek: GDB RSP gdbstub okuma katmani (YENI - TAMAMLANDI)

Android emulatore / QEMU'ya kok izni gerektirmeden baglanan bellek okuma
katmani (RESEARCH.md bolum 2'nin onerilen yolu (a) - yol (b) ptrace reverse
muhendisligi bilincli olarak reddedildi):
- Yeni modul `src/core/RspReader.*`: GDB Remote Serial Protocol istemcisi,
  IMemoryReader arayuzunun tam uygulanmasi (Read/Write/Modules/
  MainModuleBase/TargetName/IsLiveProcess/IsOK/LastError/MaxAddress).
- Paket katmani: $payload#csum cerceveleme + +/- ack, QStartNoAckMode
  pazarligi, RLE sikistirma cozumu (*<c>, c<=126) ve "} "+XOR-0x20 escape
  cozumu (GDB "Binary Data" - $ # * } karakterleri; yanlis "{"+literal
  varsayimi ilk turda duzeltildi - fixture '#'-iceren modul adiyla kanitladi).
- Bellek: `m addr,len` okuma (PacketSize'a gore 2048 bayt'lik parcalar,
  kismi veri DONMEZ - eslezik tasan okuma butun olarak hatali), `M addr,
  len:data` yazma (hex modu --hex-live ile canli yama).
- Moduller: qXfer:libraries-svr4:read XML'i ofset ilerleterek cok-parcali
  (m/l) okuma; name="..." + segment address="0x..." parse'i; ana modul
  qOffsets Text= (gdbserver kurali: ana yuklenebilir listede YOK). Modul
  boyutu qXfer'da gelmediginden guest bellekteki ELF header + program
  header'lari okunup PT_LOAD p_memsz sonlarindan hesaplanir (ELF32+ELF64,
  little-endian; firstLoadPvaddr yuk-bias duzeltmesi) - boylece ModuleImage
  snapshot hattina girecek boyut bilgisi uretilir.
- Soket katmani HttpServer.cpp aboneligi (Winsock2 | POSIX), 5 sn timeout,
  mutex'li Exchange (serve hattinda guvenlik), dtor'da nazik `D` detach.
- CLI: `--rsp <host:port>` (or. `DumperPro --rsp 127.0.0.1:5555`; emulator
  `-qemu -gdb tcp::5554` sonrasi gdb portu 5555). `--hex --rsp` ile canli
  hex/typed/AOB/yama akisi ELF hedeflerde bugunden calisir; UE SDK hatti
  PE-based ModuleImage beklediginden ELF modulde statik-analiz hattina
  yonlenir (bilincli sinir, dokumante).
- Dogrulama: sentez RSP sunucusu `tests/rsp_fixture.py` (stdlib-only;
  sandbox'ta gdbserver/qemu yok - gercek gdbstub protokolunu taklit eder:
  RLE'li hex yanitlari, parcali m/l qXfer akisi, escape'li modul adi,
  QStartNoAckMode, E14 eslezik, tam-haritali ELF64 modul bolgeleri) +
  `tests/rsp_harness.cpp` (IMemoryReader sozlesmesi e2e):
  **32/32 PASS**. CLI e2e: `--hex --rsp` ile u32/u64/float/str okumalari
  birebir; baglanti/format/eslezik hata yollari ipucu mesajlariyla kanitli.
  Regresyon: tam motor derlemesi temiz.
- Sinirlar: hedef durdurulmusken okuma en guvenilirdir (calisirken okuma
  stub'a gore E/timeout - sessiz yanlis veri yok); UE SDK uretimi ELF modulde
  bu turde kapsam disi (ELF UE hatti statik dosya moduyla);
  qXfer:libraries-svr4 desteklemeyen stub'lar yalnizca ana modulu gorur
  (qOffsets fallback).

### 1.24 UE paket konteynerleri: .pak/.utoc icerik listeleme (YENI - TAMAMLANDI)

RESEARCH.md bolum 5'in uygulanmasi (roadmap 2.3): FModel hizasi YALNIZCA
icerik listesi - asset acma/cozme acikca kapsam disi:
- Yeni modul `src/file/PakLister.*` (AES-128 core dahil, yalnizca index
  cozumu icin; ECB + CTR (IV12 + BE32 sayac, CUE4Parse CounterPrefixSize=12
  kurali), bagimsiz mini core).
- .pak: FPakInfo footer taramasi (magic 0x5A6F12E1; alan sirasi GUID(16) ->
  EncryptedIndex(1) -> Magic -> Version -> IndexOffset -> IndexSize ->
  IndexHash(20); aday footer boylari 24/44/61/93/125/157/189/221/222/225/262 -
  v1-2/v3-6/v7/v8(1-4 ad)/v8a-v10-v11/v9/v14/v15 kapsami). v10+ primary index
  (mount + fileCount + PathHashSeed + PathHashIndex/DirectoryIndex referanslari
  + encodedPakEntries + non-encoded tam FPakEntry'ler) + directory index
  (dizin/dosya + rel ofset; encoded FPakEntry bitfield'i UE DecodePakEntry
  birebir: [0-5] blockSize/2048 (0x3f -> ayri u32), [22] encrypted, [23-28]
  comp index, [29-31] 32-bit-guvenli alan bayraklari); v8- klasik index
  (mount + path'ler + tam FPakEntry; v8 standart compIdx u8).
- .utoc (IoStore Zen TOC): magic "-==--==--==--==-" (RESEARCH'teki eski
  'TOCZ' tahmini kaynaklardan DUZELTILDI), header 144 bayt (CUE4Parse
  FIoStoreTocHeader duzeni; UE5- ve UE6+ varyantlari), ChunkId 12 bayt
  (id+idx+pad+type), OffsetAndLength 10 bayt (5+5 big-endian kisaltilmis
  u64), perfect hash bolgeleri (v4/v5), compression block entry 12 bayt,
  AES_CTR IV tablosu (v10+, implicit blockCount + indexed), comp adlari,
  imza bolgesi (Signed), directory index agaci (FIoDirectoryIndexEntry 16B /
  FIoFileIndexEntry 12B (UserData -> ChunkIds) + string tablo; child/sibling/
  file zincirleri yigit ile gezilir - rekursiyon yok).
- Sifreli index: pak EncryptedIndex + utoc Encrypted (ECB) AES anahtarla
  cozulur (--pakey 32-hex > games.ini [game] pakey onceligi); anahtar yoksa
  footer/TOC metasi raporlanir + "sifreli index" etiketi + liste YAZILMAZ
  (sessiz bozuk cikti yok); blok-hizali olmayan sifreli index hata etiketi.
- Ciktilar: rapor bolumleri (FOOTER/TOC HEADER/ICERIK/CHUNK ORNEGI) +
  analysis_report.json "packages" ozet bloku + ayri `<stem>_packages.txt`
  (kayit sayisi + ilk 512 yol) ve `--json` ile `<stem>_packages.json`
  (cap 1024 kayit: path/offset/size/chunkType).
- Turlar: UniFormat::SniffMagic'e "pak" (footer taramasi, son 300 bayt) ve
  "utoc" (basta 16 bayt) eklendi; StaticAnalyzer'a iki yeni kind dali +
  StaticReport'a pak/utoc tasima alanlari; --help ve README ornekleri.
- Dogrulama: sentez uretici `tests/pak_fixture.py` ( UnrealPak yerlesimleri
  birebir: v11 primary index + encoded 64-bit alanli entry'ler + non-encoded,
  v8 klasik index, v11 sifreli (ECB; primary TAMAMI sifreli + blok-hizali
  boyutlar - UE FAES davranisi), utoc (DirectoryIndex surumu, root/kardes/
  cocuk agaci, 3 chunk tipi), utoc sifreli (ContainerEncryptionMethod=10),
  bozuk footer) + CLI e2e: **62/62 PASS** (analysis_report.txt yollari,
  analysis_report.json "packages" alanlari, packages.txt/json kayitlari,
  offset/boyut dogrulamalari, anahtarsiz listedOk=false + packages.txt
  YAZILMAZ kaniti). AES core dogrulamalari: FIPS-197 C.1 vektoru + openssl
  (ECB encrypt/decrypt + CTR 48 bayt) birebir; tur-arasi state'ler
  FIPS-197 C.1 ile tur-tur eslestirildi (ilk turda son tur ShiftRows yonu
  ve InvCipher tur indeks kaymasi bulundu, duzeltildi).
  Regresyonlar: tam motor derlemesi temiz (yalniz 2 onceden-var uyari),
  rsp harness 32/32 PASS, AXML e2e 4 APK rc=0.

### 1.25 Kapali (sifreli) FName havuzlari: XOR-32 kurtarma + tespit (YENI - TAMAMLANDI)

RESEARCH.md bolum 3'un uygulanmasi (roadmap 2.3; arastirma + tespit
iyilestirmesi + garanti cozum YOK gereksinimi korundu):
- Model (RESEARCH'teki "Len alani degil veri baytlari" sifreleme): giris
  HEADER'lari (bIsWide+Len) korunur, havuz verisi (girdi verisi + align
  pad'leri) dword-hizali 32-bit XOR anahtariyla sifrelenir; anahtar bayt
  pos = blok-ici global ofset % 4.
- Kurtarma: UE FName havuzunun ilk girdisi her zaman ANSI "None" (4 bayt)
  oldugundan, veri ofsetleri 2..5'teki 4 bilinen bayt 4 anahtar bayt posuna
  (2,3,0,1) dagilir ve anahtar TEK girdiden tam kurtarilir; printable-oracle
  + giris yuruyusu dogrulamasi (count >= 8, bad = 0, ilk isim "None") adayi
  filtreler (align 2 ve 4 denemeleri). Kurtarilan anahtarla havuz tam
  okunur; ModeInfo'ya "[xor32-recovered key=0x...]" etiketi.
- Kurtarilamaz sifreleme (RSA/rolling-anahtar tarzi): "sifreli havuz" tespit
  sinyali: blok0 pointer makul + ilk giris header'i makul (ANSI, len makul)
  + ham veri printable-orani < %50 (rastgele veri ~%37-40, gercek havuz
  ~%85+). Tespit durumunda: "SIFRELI HAVUZ" etiketi + isim cikisi 0 +
  FailWithHint'te ozel ipucu (sessiz bozuk isim uretme YOK).
- WalkEntriesLocal/ProbeFirstBlock'a xorKey parametresi (0 = identity -
  mevcut yollarda davranis degismedi); NameArray'e EncPoolDetected/
  EncPoolRecovered/EncPoolKey/EncPoolInfo arayuzleri.
- Dogrulama: sentez uretici `tests/fn_fixture.py` (minimal PE + FNamePool;
  3 varyant: plain / xor32 / unknown - unknown: header'lar makul, veri
  rastgele) + `tests/fn_harness.cpp` (gercek FileReader -> NameArray hatti):
  **19/19 PASS** (plain: isimler birebir + enc bayraklari temiz; xor32:
  anahtar dogru kurtarilir + cozulmus isimler birebir + ModeInfo etiketi;
  unknown: TryInit FALSE + EncPoolDetected + cikis 0 + "SIFRELI" etiketi).
  Regresyonlar: tam motor derlemesi temiz, cdo harness PASS (0 hata).

### 1.26 Surucu imzali yukleme paketi (sign/cab/install kitleri - YENI - TAMAMLANDI)

RESEARCH.md bolum 4'un uygulanmasi (roadmap 2.3): KERNEL.md sozlesmesini
uygulayan surucu icin Windows tarafinda uclu imzalama/yukleme kit seti
(`windows/`):
- `sign.ps1`: TestCert (self-signed kod-imza sertifikasi: New-SelfSignedCertificate
  CodeSigningCert/SHA256/2048, thumbprint + izleme adimlari), Sign (signtool
  /fd SHA256 /td SHA256 /tr TSA /ds; CertThumbprint ya da PfxFile ile
  .sys/.cat/.dll; signtool'u WDK/SDK bin agacindan otomatik bulur), Verify
  (signtool verify /pa /all).
- `make-cab.ps1`: Hardware Dev Center "attestation signing" (WHQL/HLK
  gerektirmeyen hizli akis) gonderim paketi: .inf/.sys zorunlu icerik
  kontrolu + .cab uretimi (cabarc/MakeCab otomatik tespit; MakeCab yolu DDF
  tanimi ile), Dev Center adim talimati.
- `install-driver.ps1`: test-signing akisi (certutil -addstore Root+
  TrustedPeople + bcdedit testsigning durumu/uyarisi) veya attestation akisi;
  pnputil /add-driver /install + sc create (kernel, demand start) + sc start/
  query + -Uninstall kacisi (sc stop/delete + pnputil /delete-driver talimati);
  yonetici yetkisi dogrulamasi.
- Belgeleme: windows/README.md "6. Surucu imzalama ve yukleme" bolumu +
  dosya tablosu; docs/KERNEL.md bolum 5'e kit referansi ve "HVCI/Secure Boot/
  Smart App Control hedeflerde test-signing YETERLI DEGILDIR - attestation
  zorunlu" notu (RESEARCH planindaki README notu birebir).
- Dogrulama: sandbox'ta PowerShell/WDK bulunmadigindan script'ler burada
  calistirilamaz (kullanici Windows makinesinde dogrulayacak); elle denetim
  yapildi (PS 5.1 uyumu: ${env:ProgramFiles(x86)} erisimi, $args yerine
  adlandirilmis splatting degiskeni, sc.exe net tedavulleri) ve Windows
  makinesinde uygulanacak deneme akisi README bolum 6'da belgeli.

### 1.27 Cagri grafigi: `--graph` (YENI - TAMAMLANDI 0.6.6)

Dosyada API'ler - bagli yollar - cagiranlar/cagrilanlar - adresli graph ciktimi
(kullanici istegi: "dosyada api leri-bagli yollari-bunlari cagiranlar ve bunlarin
cagirdiklari ... graph gostermi adresleriyle birlikte cagirilarin birbirini
gosteren bagliliklarla").

- Yeni modul `src/graph/CallGraph.{h,cpp}`; `DumperPro --file <exe/so> --graph`.
- Fonksiyon keşfi: PE x64 -> .pdata exception directory (kesin sinirlar;
  `PEFile`'a `DataDirRva/Size` + `EntryPointRva` erisimcileri eklendi);
  yoksa exec bolumlerde E8 rel32 hedef taramasi. ELF -> STT_FUNC dynsym;
  stripped .so'da E8 taramasi.
- Kenarlar: dogrudan call (E8 rel32, site VA kayitli), tail-call (E9 rel32),
  IAT cagrisi (FF 15/FF 25 disp32 -> FirstThunk slot RVA -> "dll!func";
  `PEImportDll.iatRvas` yeni paralel dizi), ELF PLT cagrisi (call -> .plt
  girdisi -> .rela.plt r_offset -> .dynsym adi -> "plt:open" dugumu).
- Dugum aciklamalari: api referanslari (dll/func/via/slotVa), RIP-goreli dize
  referanslari (lea/mov reg,[rip+d32] -> .rdata/.data; ASCII + UTF-16LE),
  tahmini hesaplama yogunlugu (imul/mul-div/shift opcode sayaci - heuristic).
- Ciktilar: `callgraph.txt` (Turkce rapor: en cok cagrilan ilk 20, dll basina
  api sayisi, ornek kenarlar), `callgraph.json`
  (`{"format":"dumperpro-callgraph","version":1,...}` dugum+kenar+api+dize),
  `callgraph.dot` (Graphviz; giris amber, api kesikli), `callgraph.csv`.
- Kepenler: `--graph-max <n>` (default 1500 dugum), kenar 20000, dugum basina
  8 dize / 16 api; boyut-0 dugumler (entry/unknown) sonraki fonksiyon
  baslangicina keklenir.
- Test: `tests/graph_fixture.py` (sentetik PE32+ x64: .pdata + kernel32 IAT +
  "C:\Games\data.pak" dizesi + imul; sentetik ELF64: dynsym + .plt +
  .rela.plt + .init_array + .rodata) + `tests/graph_harness.cpp` ->
  **60/60 PASS**; gercin gcc -shared .so ile CLI e2e dogrulamasi.
- Web platformu kopyasi: `src/lib/analysis/callgraph.ts` + analyzer "graf"
  sekmesi (SVG katmanli graf + akis izi listesi; bkz. 1.28 web notu).

### 1.28 Program akis izi: `--flow` (YENI - TAMAMLANDI 0.6.6)

Kullanici istegi: "graph cozumu modulu ile program acilis ve sonrasindaki
cagirilar ve sureci gosteren programin kapanmasina dogru siralanmis akisi
ilgili fonksiyon/dizin/string/cagiri/hesaplama vb aciklamali gosterecek
cozumleme yeni modulu".

- `DumperPro --file <exe/so> --flow`; graf modulu uzerine kurulu (ayni
  fonksiyon keşfi + kenarlar kullanilir).
- Fazlar: `baslangic-oncesi` (PE TLS callback'leri / ELF .init_array
  kuruculari) -> `baslangic` (giris noktasi) -> `calisma` (entry'den DFS
  pre-order keşif sirasi; cocuklar cagri site adresine gore sirali) ->
  `kapanis` (ExitProcess/TerminateProcess/exit/_exit/abort cagirisi olan
  fonksiyonlar + ELF .fini_array yikicilari).
- Her adim Turkce aciklamali: api kategorisi anahtar-kelime ile ("IAT:
  kernel32!CreateFileW - dosya IO", "PLT: fopen - dosya IO"), dize kategorisi
  ("dize: \"C:\Games\data.pak\" - dizin/dosya yolu"), hesaplama ("hesaplama-
  yogun bolge (tahmini: imul/mul-div/shift skoru ...)").
- Ciktilar: `flowtrace.txt` (numarali, derinlik girintili), `flowtrace.json`
  (`{"format":"dumperpro-flowtrace",...}`), `flowtrace.dot` (faz renkli zaman
  cizelgesi) + `callgraph.json` (akisin kaynagi).
- Yontem notu ciktilarda acik: decoder-free (E8/E9/FF 15 + lea/mov rip);
  tam disassembly degildir, tahmini bilgi.
- Test: graph_harness PE+ELF akis kontrolleri (faz sirasi init < entry <
  kapanis) - 60/60 kapsam icinde.

### 1.29 Linux proses okuma + platform API arastirmasi (YENI - TAMAMLANDI 0.6.6)

Kullanici istegi: "windows disinda diger sistem apilerinide arastir incele
dogrula ve projemize ekleyebilirmiyiz bak".

- Arastirma belgesi: `docs/CROSSPLATFORM.md` (Linux/Android/macOS/iOS API
  tablolari, yetki gereksinimleri, kabul/reddedilen yollar, sonraki donem
  onerileri B-1..B-4).
- EKLENDI: `ProcLinuxReader` (`src/core/ProcessReader.cpp` `#elif
  defined(__linux__)` dal) - `/proc/<pid>/mem` pread/pwrite + `/proc/<pid>/maps`
  modul listesi + `/proc/<pid>/exe` ana modul; `CreateProcessReader` Linux'ta
  artik gercek (pid veya cmdline taramasi); `ListLiveProcesses` Linux'ta
  gercek (comm/cmdline/attachable/UE-Unity ipuclari + --deep exe taramasi).
  Windows dali degismedi; macOS/diger `#else` stub'u korundu.
- Dogrulama: `tests/proclinux_harness.cpp` fork-tabanli oz-test **21/21 PASS**
  (Read/Write/Modules/MainModuleBase/TargetName/ListLiveProcesses + zarif
  hatalar); `--list-processes` Linux'ta gercek cikti; gercin gcc -shared .so
  ile `--graph`/`--flow` CLI e2e.
- Sinirlar (kabul): baska kullanici prosesi okunamaz; ptrace_scope kisiti;
  ana modul ELF oldugundan UE dump hatti (PE bekler) Linux exe'sinde durur
  (ELF dump hatti oneri havuzu B-2).

### 1.30 String/API xref ters indeks (YENI - TAMAMLANDI 0.6.7)

Roadmap 2.4 B-5 + A-4 ("String xref modulu: tum .rdata dizelerinin referans
edildigi fonksiyonlar (ters indeks JSON)" + "cagri grafigine xref tablosu:
string->fonksiyon ve api->fonksiyon ters indeks + --graph-xref <sorgu>").

- EKLENDI: `src/graph/Xref.{h,cpp}` - CallGraph fonksiyon keşfi uzerine
  ucuz katman: (1) veri bolumlerinin (okunabilir + calistirilamaz) TAM dize
  havuzu (ASCII >= 4 printable + UTF-16LE >= 4 karakter; kepen 32768 dize,
  16 MiB/bolum); (2) tum fonksiyon govdesi lea/mov reg,[rip+disp32] hedef VA
  taramasi -> dize havuzu eslesmesi -> (dize -> fonksiyon + site VA'ler)
  ters kenari (CallGraph'in dugum-basina 8-dize kepenini asan referanslari da
  yakalar); (3) api ters indeks: PE IAT kenar kind==2 + ELF PLT kenarlari
  (E8/E9 -> plt node.apis[0]; PLT apilerinde slotVa=0 cakismasi node-VA
  haritasiyla cozulur) -> api -> cagiranlar + site VA'leri.
- CLI: `--graph-xref [metin]` - metin verilirse case-insensitive alt-dize
  sorgusu (dize + api adlari, xref_query.txt olarak da yazilir); verilmezse
  tam tablo dokumu. Ciktilar: `xref.txt` (Turkce), `xref.json` (VA'ler string
  hex; refs[].sites dizisi), `xref.csv` (type,va,label,section_or_via,
  ref_func,ref_func_va,site). `--graph-max` kepenini paylasir.
- Dogrulama: `tests/xref_harness.cpp` - graph_fixture.py fiksturleriyle
  **44/44 PASS**: PE dize VA/entry+f_b referanslari (mov+lea rip), IAT slot
  VA + cagiran eslesmesi (CreateFileW<-f_b, GetSystemTimeAsFileTime<-entry,
  ExitProcess<-f_c), case-insensitive sorgu (dize + api), JSON/CSV/TXT sema;
  ELF .rodata VA/func2 referansi + PLT exit<-func1 + site VA. CLI e2e
  `--graph-xref "data.pak"` cikti dogrulandi.
- Sinirlar (CallGraph ile ayni): disassembler yok (heuristic; data/
  displacement yanlis-eslesmesi mumkun); x86 PE32 + AArch64 kenar taranmaz.

### 1.31 Anti-cheat/packer koruma raporu genisletmesi (YENI - TAMAMLANDI 0.6.7)

Roadmap 2.4 B-6 ("Anti-cheat/packer raporu genisletme: import tablosundan
bilinen AC DLL imza listesi + entropy paket ipuclarini rapor sekmesine").

- `SecurityHintsFromImports` (StaticAnalyzer.cpp) genisletildi:
  (1) bilinen anti-cheat listesi 5'ten 15'e: XIGNCODE3, nProtect GameGuard,
  FACEIT, ESEA, mhyprot/HoYoKProtect, Tencent ACE, TenProtect, NetEase NEAC,
  PunkBuster, FairFight (+ mevcut EAC/BattlEye/VAC/Ricochet/Vanguard);
  (2) anti-debug API tespiti: IsDebuggerPresent/CheckRemoteDebuggerPresent/
  NtQueryInformationProcess/NtSetInformationThread import isim taramasi;
  (3) VMProtect/Themida koruma etiketleri import+dize taramasi.
- `PackerHintFor` (PEFile.cpp) genisletildi: MPRESS, PECompact, FSG, UPack,
  MEW, Obsidium, Boom, yoda's Crypter (mevcut VMProtect/Themida/UPX/ASPack/
  Petite/NsPack/Enigma'ya ek); bolum entropisi satirlarinda "[YUKSEK]" +
  packer ipucu olarak rapora akiyor (mevcut entropi hatti).
- Web hizalamasi: `src/lib/analysis/engine.ts` ANTI_CHEAT marker listesine
  PunkBuster/FairFight/NetEase NEAC + Anti-debug (API/string) imzalari
  eklendi; web "Motor & Guvenlik" sekmesi (r.security.antiCheat) otomatik
  yararlanir.
- Dogrulama: derleme + mevcut regresyonlar (fn/cdo/sig_shape/bp) PASS -
  StaticAnalyzer hatti degismeden genisletildi; yeni ipuclarinin UI/CLI
  raporuna dustugu CLI e2e ile gozlendi.

### 1.32 Scatter/batch okuma + ELF canli snapshot hatti (YENI - TAMAMLANDI 0.6.8)

Roadmap 2.4 oneri havuzu A-1 ("process_vm_readv toplu (iovec) okuma ile
ModuleImage snapshot hizlandirma") + A-2 ("ELF dump hatti: --process
Linux'ta ELF ana modul snapshot -> UE4SO tarzi cikti").

**A-1 - ReadScatter (process_vm_readv iovec toplu okuma):**

- `IMemoryReader` yeni sozlesme: `ReadScatter(ScatterRange*, count)` (donduren
  deger = TAM okunan aralik sayisi; kismi araliklar sayilmaz) +
  `SupportsScatter()` (default false; sira cagriyla Read() dongusu).
- `ProcLinuxReader` override: tek `process_vm_readv` cagrisinda 1024 araliga
  kadar (IOV_MAX); ModuleImage snapshot artik 64x1MB chunk'i tek syscall'da
  okur (500 MB modul: 500 pread -> 8 ReadScatter). EINTR yeniden deneme,
  ENOSYS/EINVAL'de otomatik sira okumaya dusus (eski kernel), delikli
  batch'te durulan araliktan itibaren sayfa (4 KiB) granulariteyle tekil
  toparlama (PagedRecover) - alt-delik sayfalar sifir doldurulur, delikten
  sonraki araliklar tekrar okunabilir olabildigi icin tekil denemeyle
  toparlanir.
- Windows dali: default sira dongusu (ReadProcessMemory zaten aralik basina
  bir cagri; davranis degismedi), kernel/leech/rsp reader'lari default'tan
  yararlanir.
- `ModuleImage::LoadFromReader` toplu yolu kullanir (SupportsScatter ise
  kBatch=64 chunk/cagri); delik uyarisi ayni.

**A-2 - ELF canli snapshot hatti (--process/--pid, Linux):**

- Linux'ta ana modul PE degil ELF'tir; eski akis "module image is not a x64
  PE" ile kesiliyordu. Yeni: `ModuleImage::IsElfImage()` - snapshot ELF
  magic'te PE parse atlanir, `main.cpp` ELF hattina yonlenir
  (`RunElfDumpMode`).
- Ciktilar: `<name>_mapped.so` (uniform mapped snapshot; Il2CppDumper/
  UE4SO/baska araclara dogrudan kaynak), `elf_report.txt` (Turkce rapor:
  mimari/tip/entry/PT_LOAD listesi/PT_DYNAMIC facts/dynsym listesi/UE
  surum dizesi/IL2CPP ipucu/ileri-adim komutlari), `result.json`
  (status=elf-dump web manifesti).
- Yeni UniFormat mapped-ELF cozumleyicileri (section header tablosu mapped
  bellekte YOKTUR; program header + PT_DYNAMIC uzerinden):
  `ParseElfMapped(d, sz, out, bias)` - Ehdr/phdr/PT_LOAD/PT_DYNAMIC facts;
  `ParseElfDynSymMapped(...)` - dynsym cikarimi; toplam sayi DT_HASH nchain >
  DT_GNU_HASH bucket/chain yuruyusu > sezgisel tarama sirasiyla bulunur.
- Bias otomasyonu (uc senaryo tek kural "val >= bias ? val - bias : val"):
  EXEC non-PIE (mutlak link VA), PIE exe + glibc (rtld .dynamic isaretcalarini
  relocate eder -> calisma VA), .so + bionic (relocate edilmez -> image-
  relative); hepsi bias=mod.Base ile dogru cozumlenir.
- Linux modul tabani duzeltmesi: ProcLinuxReader modul gruplamasi artik
  tum izinli araliklarin min-baslangicini alir (yalnizca 'x' araliklari
  tabani .text'e kayiyordu; ELF basligi r--p headers segmentinde). Modul
  sayilmasi icin yolun en az bir 'x' araligi sarti korundu (locale-archive
  gibi salt-veri eslemeler modul sayilmaz).
- Dogrulama: `tests/proclinux_harness.cpp` 21 -> 48 check (48/48 PASS):
  ReadScatter coklu aralik/sifir-uzunluk/delikli-batch, sentetik mapped-ELF
  fixture (ParseElfMapped + ParseElfDynSymMapped: DYN tipi, DT_HASH nchain=3,
  dumper_probe FUNC/GLOBAL@0x200, dumper_data OBJECT@0x220), cocuk exe ELF
  snapshot (IsElfImage + mapped parse + diske yazim); e2e: `--pid <sleep>`
  (PIE exe, 69 dynsym GNU-hash) + `--module libc.so` (1.90 MB snapshot,
  3162 dynsym DT_HASH, runtime VA'li semboller); regresyonlar graph 60/60,
  xref 44/44, fn/cdo/sig_shape/bp + pak e2e PASS.

### 1.33 PE32 (x86) destegi: PEFile + cagri grafigi + xref (YENI - TAMAMLANDI 0.6.9)

Roadmap 2.4 oneri havuzu A-3 ("`--graph` icin PE32 (x86) destegi: PEFile x86
parse + decoder-free E8 sayaci"). 0.6.6'dan beri cagri grafigi/akis izi/xref
yalnizca PE32+ (x64) goruntuleri kabul ediyordu; PEFile::Parse() PE32 (0x10B)
magic'i acikca reddediyordu. Bu tur ile eski 32-bit oyun exe'leri/dll'leri
tum PE hattina girdi.

**PEFile (temel katman):**

- Parse() PE32 optional header (magic 0x10B) kabul eder: ImageBase u32 @+28,
  data dizinleri @+96 (PE32+: u64 @+24, dizinler @+112); AddressOfEntryPoint
  / SizeOfImage / SizeOfHeaders iki formda ayni ofset. Bilinmeyen magic hala
  reddedilir.
- Yeni erisimciler: `Machine()` (0x014C i386 / 0x8664 x64 / ...) +
  `IsPe32Plus()` (0x20B | 0x10B ayrimi).
- Imports(): thunk girdi boyutu mimariye gore (PE32: 4 B, PE32+: 8 B);
  ordinal bayragi PE32'de 0x80000000, IAT slot RVA'leri ftRva + j*4.
- TlsCallbacks(): IMAGE_TLS_DIRECTORY32 (alanlar 4 B, callback dizisi 4-B VA
  girdileri) dali; PE64 dali ayni (okuma oncesi sinir denetimi de sikilesti).
- Diger PE tuketicileri (export/debug dizini, entropy, Rich, VERSIONINFO)
  format-notr; RTTI sekil taramasi x64 deseni kalir (x86'da bos donebilir,
  guvenli).

**CallGraph + akis izi (x86 dali):**

- `out.arch = "x86"|"x64"`; format etiketi "PE x86 (E8 taramasi/.pdata, N
  fonksiyon)".
- Fonksiyon keşfi ayni: .pdata varsa kesin sinirlar (12-B RUNTIME_FUNCTION iki
  formda ayni); x86 goruntulerinde genellikle yok -> exec bolumlerde E8 rel32
  hedef taramasi (kodlama iki mimaride ayni).
- IAT cagrisi: x86'da `FF 15 <disp32>` mutlak adrestir (RIP-goreci degil);
  slot VA = disp32. (x64: siteVa + 6 + rel32.)
- Dize referanslari x86 mutlak desenleri: `push imm32` (68, klasik dize
  arg'i), `mov eax,[abs]` (A1), `lea/mov r32,[abs]` (8D/8B, mod=00 rm=101).
- compute sayaci, akis izi fazlari (baslangic-oncesi TLS dahil), JSON/DOT/
  CSV/TXT ciktilari ayni sema.

**Xref (x86 dali):**

- Fonksiyon govdesi dize-referans taramasi x86'da ayni mutlak desenlerle
  (68/A1/8D/8B modrm05) calisir; veri bolumu dize havuzu mimari-notr.
- IAT api ters indeksi: kenar kind==2 slot eslemesi x86 mutlak slotVA ile
  dogru cozulur.

**Dogrulama:** `tests/graph_fixture.py` yeni sentetik PE32 x86 fixture
(graph_test32.dll + layout: .pdata YOK -> E8 taramasi yolu, 4-B thunk/IAT,
FF 15 [abs] import cagrilari, push imm32 + mov eax,[abs] dize referanslari,
imul compute); `tests/graph_harness.cpp` 60 -> 98 check (98/98 PASS):
arch=x86, E8 taramasi fonksiyon keşfi, mutlak IAT slot VA'leri, dize
icerikleri, akis izi giris->kapanis sirasi, x86 xref ters indeks + sorgu hit.
Regresyonlar: xref 44/44, cdo/bp/fn PASS. Windows x86 PE'leri gercek
makinede --graph/--flow ile dogrulanabilir (kullanici adimi).

### 1.35 D-1 faz 2 + D-4 faz 4 (0.7.1): BC7/BC6H/ASTC cozuculer + IoStore derin cozumleme (YENI - TAMAMLANDI)

Oneri havuzu 2.4-D'nin "ileri vade" maddeleri; arastirma dokumani
`docs/INTEGRATION-RESEARCH.md`.

**D-1 faz 2 - doku cozucu tamamlama (web, sifir-bagimlilik TS):**

- **BC7 cozucu** (`bc7.ts`): tum modlar 0-7 (LSB-first sifir-sayim mod
  yuruyusu), 2/3 alt-kume partition tablolari (128 desen, 128/129 fix-up
  isaretleri), P-bit (mod 1 paylasik, digerlerinde endpoint-basina), MSB
  replikasyonu, rotasyon (R/G/B) + index secim biti (mod 4/5), 2/3/4-bit
  agirlik tablolari. DDS (DX10 98/99) + KTX (GL_COMPRESSED_RGBA_BPTC_UNORM)
  hatlarina bagli.
- **BC6H cozucu** (`bc7.ts`, ayni modul): UF16/SF16 tum modlar 0-13; mod
  switch govdesi bcdec.h (MIT) switch'inden PROGRAMATIK dokuldu (14 case,
  220 alan-okuma op'u - elle aktarma hatasi sifir); delta/transform-inverse +
  unquantize + finish_unquantize (31/64 ve 31/32 olcek) + rygorous half->float.
  RGBA8 cikis politikasi: 0..1 kepenk (HDR degerler kepenklenir, not ile).
- **ASTC LDR cozucu** (`astc.ts`): void-extent (LDR uniform renk; F16/HDR ->
  gri), tum LDR CEM'ler (0,1,4,5,6,8,9,10,12,13; luminance/RGB/RGBA dogrudan,
  delta, mavi-daralma+takas, base+scale, CEM 10 alfa dogrudan), HDR CEM'ler
  (2,3,7,11,14,15) -> gri kepenk + sayac; ISE trit/quint kod cozumu (Arm
  portable yolun birebir portu: 2,2,1,2,1 / 3,2,2 aralikli okuma +
  trits_of_integer/quints_of_integer tablolari); blok mod tablosu
  (decode_block_mode_2d portu); partition hash52 + select_partition (1-4
  bolme, small-block koordinat katlama); agirlik unquantize (12 seviye
  scrambled->unquant tablosu) + bilinear infill (Arm
  compute_decimation_info formulu: scale=((1024+tx/2)/(tx-1)), +32>>6);
  dual-plane (2-bit plane2_component); renk quant seviye secimi
  (quant_mode_table[10][128]) + 17 renk unquant tablosu; 16-bit
  interpolasyon -> ust 8-bit u8 cikisi.
- **Dogrulama**: BC7/BC6H - bcdec.h (MIT) referans C donanimi ile 905/905
  vektor birebir (BC7 389 tam bayt eslesme; BC6H UF16+SF16 float toleransli
  = bit-esdeger); ASTC - Arm astc-encoder (Apache-2.0) "none" SIMD derlemesi
  ile 4x4/5x4/6x6 blok boyutlarinda gradyan+rastgele goruntu 64/64 blok
  birebir (u8 seviyesinde); DDS DX10->BC7 hatti 393/393 blok birebir.
- **texture.ts baglama**: decodeTexture switch'e BC7/BC6H/BC6H_SF case'leri
  + ASTC_WxH default dalı (blok = sabit 16 B); "Doku" sekmesi ayni - PNG
  onizleme + kanal izolasyonu yeni formatlarda da calisir.

**D-4 faz 4 - IoStore .utoc derin cozumleme (`gamefiles.ts`):**

- **Duzeltme**: TocEntry duzeni 21 B/girdi (ChunkId 12 + Flags 1 + Offset
  u32@13 + Size u32@17; eski kod 20 B + offset@12 okuyordu - Flags baytini
  offset'in icine okuyordu).
- **Header genisletme**: blockEntrySize u8@20, PartitionSize i64@24,
  PartitionCount u8@32, CompressionMethodNameCount u8@33, CompressionBlockSize
  u32@36, bEncryptedIndex u8@56, bIndexed u8@57 (eski kod partitions@28 ve
  compCount@32 okuyordu - alan kaymasi).
- **Dizin indexi (UE5.1+, v3/bIndexed)**: FIoDirectoryIndexResourceHeader
  {HeaderSize, EntryCount, DirectoryIndexOffset} + 12 B girdiler
  {NameOffset, ChunkIdIndex, NextEntryIndex} + ad tamponu; dosya girdileri
  (ChunkIdIndex != 0xFFFFFFFF) chunk kayitlarina eslenir (ad -> chunkId hex +
  offset + size); klasor girdileri sayilir; akil-saglik kepenkleri (girdi
  sayisi <= 4M, ad tamponu siniri) + durust hata notlari.
- **Chunk tipi sayimi**: tum girdiler yurunur (2M kepenk), tip basina sayim
  (PackageData/ContainerIndex/InternalPackageData/PackageStoreEntry/...).
- **UI**: "Oyun Dosyalari" utoc paneli: "index sifreli"/"bIndexed" rozetleri,
  blok boyutu, chunk tipi sayim rozetleri + **Paket Adlari paneli** (arama +
  chunk id filtresi + JSON indirme; `UtocPackagePanel`).
- **Dogrulama**: sentetik v3 fixture (220 B header + 4 girdi + 2 blok + 2
  sikistirma adi + 6 girdili dizin indexi) - version/bayraklar/sikistirma/
  census/4 paket adi + 2 klasor birebir; gercek UE5 .utoc dosyalariyla
  saha dogrulamasi kullaniciya acik (layout empirik).

---

### 1.34 6-depo entegrasyonu (0.7.0): web sekmeleri + C++ graf/serve genislemesi (YENI - TAMAMLANDI)

Roadmap 2.4-D; arastirma dokumani `docs/INTEGRATION-RESEARCH.md` (6 GitHub
deposunun README/kaynak yapisi incelendi; ilke: kod kopyalama yok, format
davranisi referans; GPL-3 (Snooper/CUE4Parse) kod vendoring YAPILMAZ).

**Web tarafı (Next.js, sifir-bagimlilik TS):**

- **D-1 Doku cozucu** (`texture.ts` + `/api/uploads/[id]/texture` + "Doku"
  sekmesi): DDS/KTX/KTX2/PVR/ASTC konteyner tani + BC1/BC3/BC4/BC5 +
  ETC1/ETC2 yazilim cozum (BC7/BC6H/ASTC faz 2) + kendi PNG encoder (zlib
  chunk yazici) + kanal izolasyonu (R/G/B/A) + mip secimi.
- **D-3 UE asset derin okuyucu** (`ueasset.ts` + `/api/uploads/[id]/assetdeep`
  + "Asset Derinligi" gorunumu): PackageFileSummary + isim tablosu +
  import/export tablolari + export basina FPropertyTag yuruyusu (Int/Float/
  Bool/Str/Name/Object/Struct/Array/Set/Map/Enum/Byte/SoftObject/Delegate) +
  JSON disa aktarma (UAssetAPI davranisi referans; yazma yok).
- **D-5 Magaza manifestolari** (`storemanifest.ts` + "Magaza" sekmesi): Epic
  .manifest (legacy magic 0x44AF44 + modern), .item/.cloudappmanifest JSON,
  BuildManifest.xml, Steam .acf (vdf.ts uzerinden), depot manifest yuzeyel,
  GOG galaxy JSON.
- **D-6 Cokme gunlugu** (`crashlog.ts` + "Cokme" sekmesi): .NET/Mono stack
  demystify (async `d__N.MoveNext`, lambda `b__N`, localfunc `g__Local|N`,
  backtick jenerikler, dusuk-degerli frame ayiklama; Ben.Demystifier
  semantigi) + Unity player.log / UE fatal/assert / dotnet istisna gruplama +
  platform ipuclari.
- **D-6 faz 2 hata-mesaj-zinciri** (`demystifyAnalysisError`): analiz
  modullerinin hata/uyari metinlerini "ne oldu - neden - ne yapmali"
  zincirine cevirir; rapor sekmesi "Kismi parse uyarilari" satirlari bu
  formatta (12 bilinen kalip + genel dusus).
- **D-4 pak v10/v11 derin dizin indexi** (`pakindex.ts` +
  `/api/uploads/[id]/pakindex` + "Pak Dizini" paneli): footer yuruyusu +
  birincil index onundeki tam FPakEntry (52 B) + FPakPrimaryIndex alanlari
  (mount/entry/pathhash/dizim offsetleri + encryption bayraklari) +
  FPakFullDirectoryIndex (dosya + dizin kayitlari, UE sayac + sayaçsız
  fallback) + klasor agaci/filtre/arama + JSON indirme; **AES-256-ECB sifreli
  index cozumleme** (kullanici 64-hex anahtari; istek omru, diskte/DB'de
  yok; yanlis anahtar durumunda dogrulama hatasi); zlib birincil index;
  Oodle -> durust hata. Ayrıca footer bEncryptedIndex okuma duzeltildi:
  v9+ guid(16B) SONRASI enc bayragi magic'e komşu (C++ PakLister.cpp ile
  ayni duzen; eski -17 ofseti guid ilk baytini okuyordu).
- **D-2 faz 1 disasm uzantisi** (`disasm.ts`, zydis referansli kapsam):
  VEX (C4/C5) cozumu - yaygin AVX uyeleri mnemonic ile (vmovups/apd/aps +
  dqa/dqu, vadd/vmul/vsub/vmin/vdiv/vmax/vsqrt/and/or/xor ps/pd/ss/sd,
  vshufp/vcmpp* imm8, vpcmpeq*, vucomis, vcvtsi2ss/sd, vcvtts*2si),
  bilinmeyen VEX/0F-38/0F-3A sergilerinde ModRM-tabanli MINIMUM UZUNLUK
  cozumu (1 bayt kayma yerine tam komut atlama); POPCNT/LZCNT/TZCNT,
  AES-NI (0F 38 DB-DF), MOVBE, PTEST, PCLMULQDQ, PALIGNR, blend*;
  `AsmInsn.rel` yapisal E8/E9/EB+jcc goreli hedef gostergesi (index.ts
  annotation'i regex yerine bu alan kullanir).

**C++ tarafı (DumperPro motoru, b522d59'da kaydedildi):**

- A-5: `--serve` GET /graph (gomulu JSON + vanilla JS SVG cagri grafigi:
  arama/tooltip) + /dashboard + /out rotalari (HexTool deseni; "basit hizli
  performans GUI" ilk adimi - C maddesi kapsaminda).
- A-6: DEX cagri grafigi (BuildDex: class_defs -> class_data -> code_item
  yuruyusu; invoke-kind 35c/45c; sentetik DEX dogrulamasi).
- A-7: functions.json UFunction callees (RF_Function markali native govde
  E8 rel32 + BP EX_* sinif duzeyi; games.ini class.scriptoff opt-in).
- A-8: il2cpp VA->"Ns.Class:Method" adlandirma (CodeRegistration metod
  pointerlari; yalnizca sub_/loc_ adlari degisir).
- B-4: `--cfg` temel blok grafigi (cfg.json + dongu ozeti; decoder-free
  jcc uzunluk cozucu; graph_test.dll dogrulamasi).

---

### 1.36 D-2 faz 2 + D-3 faz 2/3 (0.7.2): Zydis vendoring + Kismet bytecode + .usmap sema (YENI - TAMAMLANDI)

Oneri havuzu 2.4-D'nin acik kalan maddeleri; arastirma dokumani
`docs/INTEGRATION-RESEARCH.md`. Referans dogrulamasi upstream kaynak
incelemesiyle yapildi (CUE4Parse KismetExpression.cs/EExprToken.cs/UsmapParser.cs,
UAssetAPI StructExport.cs/AssetBinaryReader.cs/EGame.cs eslemeleri; 0.7.2'de
kaynak-temelli dogrulama, basta hafizadan yazilan tablolarin duzeltmesi).

**D-2 faz 2 - Zydis vendoring + `--asm` (C++ motoru):**

- **Zydis v4.1.1 vendoring** (`vendor/zydis/`): Zycore bagimligiyla birlikte
  (99 dosya; include/src/Generated tablolari + LICENSE x2 + VENDOR.md kayit);
  .git/docs/examples/tests/msvc/cmake agaclarini temizlendi. C11 +
  ZYDIS_STATIC_BUILD/ZYCORE_STATIC_COMPILE tanimlariyla 18+13 C TU derlenir,
  g++ motoruyla baglanir (tam regresyon EXIT 0).
- **`--asm <file> [offset] [len]`** (`src/asm/AsmTool.{h,cpp}` + main.cpp
  dispatch): x86-64 Intel-sozdizimi listeleme (ADDR/BYTES/INSTRUCTION kolonlari,
  hex ofset + bayt + mnemonic/operand), 1 MiB giris + 8192 komut kepeni,
  db 0xFF fallback; **`--asm-json`** (addr/offset/length/bytes/text/bad;
  JSON dogrulanmis). `--modules` asm kaydi (0.1.0). CMakeLists zydis_vendor
  static lib hedefi (EXISTS guard'li).
- **Dogrulama**: E8 rel32 call + 0F 84 jz + C5 VEX vmovups + 0F 05 syscall
  blob'u birebir (uzunluklar 5/6/8/2, rip-goreli cozum 0xD+8+0x10=0x25);
  offset/len argumanlari; --modules/--help regresyonu.

**D-3 faz 2 - Kismet (Blueprint) bytecode okuyucu (`kismet.ts`, web TS):**

- **Opcode tablosu**: CUE4Parse EExprToken.cs birebir (UE4+/UE5.8 tablosu;
  0x00 LocalVariable ... 0x73 AutoRtfmAbort; 100 ifade sinifi).
- **Operand yuruyusu**: her komut icin upstream dogrulamali duzen
  (degisken ref'leri KismetPropertyPointer, cagrilar EndFunctionParms
  sonlandiricili param listesi, StructConst/ArrayConst/MapConst/SetConst
  kapsayicilari + End* sonlandiricilari, SwitchValue case yapisi, TextConst
  FScriptText tipleri, Context/ClassContext u32 offset + prop ptr,
  InstrumentationEvent InlineEvent FName, AutoRTFM param/terminator).
- **KismetPropertyPointer surum esigi**: UE4.26+ (FileVersionUE4 >= 522,
  CUE4Parse EGame.cs eslemesi) veya UE5 => FFieldPath (i32 count + countxFName
  + i32 owner); oncesi ham i32 FPackageIndex. Ilk okumada sahicilik
  kontrolu; anomalide legacy forma dinamik dus + not.
- **Script konumu**: property listesinden sonra i32 iCodeSize + i32
  storageSize + storage baytlari (UAssetAPI StructExport.Read); UStruct
  sinif kepeni (Function/UbergraphPage/BlueprintGeneratedClass/ScriptStruct);
  unversioned asset'lerde de calisir (property yuruyusunden bagimsiz).
- **Metin uretimi**: `let member Health = 42i`, `pure Function(1.5f, 7b)`,
  `callvirt MoveForward(self, name Attack)`, `jumpIfNot 0x2a if (...)`,
  `struct ... { ... }` tarzi tek-satir gosterim + calls/vars ozetleri.
- **Kepenkler/durst**: 2000 komut, derinlik 24, metin 240 kar, 50k toplam op;
  bilinmeyen opcode => yuruyus durur (stopReason); EndOfScript'siz bitis
  shipped normali olarak complete=true.
- **API/UI**: `UassetExportEntry.kismet/insns` (DB ozeti 64 komut; route 512;
  `/api/uploads/[id]/assetdeep` + `?json=1`); "Asset Derinligi" export
  satirinda `kismet N` rozeti, acilir panelde komut listesi (offset/opcode/
  metin) + cagri rozetleri; arama kismet cagrilari da tarar.
- **Dogrulama** (`scripts/verify-kismet-usmap.ts`): sentetik uasset (UE4.27
  FFieldPath + UE4.23 legacy i32 formlari) birebir 5 komut/metin; calls/vars;
  usmap 3 fixture; **38 PASS / 0 FAIL**.

**D-3 faz 3 - .usmap okuyucu (`usmap.ts`, web TS):**

- **Konteyner** (CUE4Parse UsmapParser.cs birebir): u16 magic 0x30C4, u8
  surum (0..5), v1+ hasVersioning, v5+ FEngineVersion (u16 major/minor/patch
  + u32 CL + FString branch), FPackageFileVersion (i32 UE4 + i32 UE5),
  custom version tablosu (i32 count + 20B/girdi), u32 NetCL; sikistirma
  (0 None, 1 Oodle, 2 Brotli, 3 ZStandard) + u32 compSize/decompSize.
- **Payload**: isim LUT (u8/u16 uzunluk), enumlar (LargeEnums u16 sayim,
  ExplicitEnumValues u64 deger + isim; oncesi ordinal), structlar (isim +
  super + u16 propertyCount/serializable + prop girisleri u16 index, u8
  arrayDim, isim, EPropertyType ordinal + tip-basina ek (EnumProperty inner+
  enum adi, StructProperty struct adi, Array/Set/Optional inner, Map key+val)).
- **Sikistirma**: None + Brotli (node:zlib brotliDecompressSync) + ZStandard
  (zstdDecompressSync varsa); Oodle => durust not (cozucumuz yok).
- **API/UI**: `detect.ts` usmap kind (magic 0x30C4), analiz ozeti ilk 500
  enum/struct; `GET /api/uploads/[id]/usmap` (+`?json=1` tam tablo) +
  "usmap" sekmesi (stat kartlari, surum/sikistirma/paket-surum rozetleri,
  struct prop tablolari + enum panelleri, arama, JSON indirme).
- **Sinir**: unversioned .uasset + .usmap ESLESMESI (schema tabanli property
  yuruyusu) ileri vade - yalnizca sema goruntuleme (durst not).
  **0.7.3 GUNCELLEME**: bu sinir kaldirildi - bkz. 1.37.

---

### 1.37 D-3 faz 4 (0.7.3): unversioned .uasset property yuruyusu - .usmap schema (YENI - TAMAMLANDI)

Oneri havuzu 2.4-D'nin "ileri vade" maddesi (6-depo entegrasyonunun son acik
kalemi). Upstream dogrulamasi 0.7.3'te birebir yapildi: UAssetAPI master
`Unversioned/FUnversionedHeader.cs` + `FFragment.cs` + `MainSerializer.cs`
Read() unversioned kolu + `ExportTypes/Export.cs` GetClassTypeForAncestry +
tip-basina PropertyTypes formatlari; Epic
`UnversionedPropertySerialization.cpp` baglantisi upstream dosyada yorumlu.

**FUnversionedHeader (`unversioned.ts` YENI modul, web TS):**

- Fragment akisi (u16 LE, FFragment.Unpack birebir): SkipNum = v & 0x7F,
  bHasAnyZeroes = v & 0x80, bIsLast = v & 0x100, ValueNum = (v >> 9) & 0x7F;
  FirstNum zinciri onceki FirstNum + SkipNum; dongu bIsLast'a kadar.
- Zero maske: hasZeroes'lu fragmentlarin ValueNum toplami kadar bit; <=8 -> 1B,
  <=16 -> 2B, aksi ceil(bits/32) x u32; bit i = (b[i>>3] >> (i&7)) & 1 (LSB).
  Bit 1 = sifir: property degeri "(sifir)", VERI TUKETMEZ (UAssetAPI
  InitializeZero semantigi).
- Fragment ilerletme (MainSerializer.Read birebir): propIndex > frag.LastNum
  iken sonraki fragment (isLast'ta dur); practicing index schema.PropCount'u
  asarsa super semaya iner (ziyaret seti + dongu korumasi).

**Sema yuruyusu:**

- Sema adi = export className (ClassIndex cozumu: import -> imp.objectName;
  export -> exp.name; UAssetAPI GetClassTypeForAncestry birebir).
- Deger okuyucular (tag yok, boyut bilgisi de yok - tip sabit):
  Bool 1B; Int8/16/32/64 + UInt16/32/64; Float/Double; Byte (usmap enum ->
  FName, yoksa 1B - BytePropertyData ReadCustom); Enum/Name (FName 8B);
  Str/Utf8/Ansi (FString); Object/Weak/Lazy/Asset/Interface/Class (i32 pkg);
  SoftObject (FString - SoftObjectPropertyData); Delegate (pkg+FName);
  Multicast (i32 count + ciftler); FieldPath (FFieldPath: i32 count + FName'ler
  + i32 resolvedOwner); Text (modern FTextHistory: None/Base/StringTable/
  RawText/OrderedFormat/ArgumentFormat/Transform/AsNumber + FFormatArgumentValue
  byte-tipli; 5..9 tarih tipleri durust kes); Optional (ReadBooleanInt i32 0/1
  + inner); Array/Set (i32 count; struct elemanlarin HER BIRI yeni header);
  Map (numKeysToRemove + keysToRemove degerleri + entries; MapPropertyData
  birebir - unversioned'da da okunur).
- Ozel struct formatlari (custom struct serialization): Vector/Rotator 3xf32,
  Quat/Vector4/Plane 4xf32, Vector2D 2xf32, Matrix 16xf32, LinearColor 4xf32,
  TwoVectors 6xf32, Box (min+max+1B), Color (i32 -> #RRGGBBAA), Guid 16B,
  DateTime/Timespan i64, FrameNumber i32, FrameRate 2xi32, IntPoint 2xi32,
  IntVector 3xi32, IntVector4 4xi32, FloatRange 2xf32, DoubleRange 2xf64,
  Int32Range 2xi32, SoftObjectPath (ozet SoftObjectPathList index'i varsa i32;
  UE5.1+ 2xFName+FString; degilse FName+FString).
- Ozet genisletmesi: SoftObjectPathsCount/Offset artik yakalanir +
  SoftObjectPathList okuyucu (ueasset.ts).

**Baglama ve UI:**

- `ueasset.ts`: parseUassetDeepInfo(buf, mappings?) opsiyonel parametre;
  unversioned export'larda schema yuruyusu + sonrasinda Kismet denemesi; usmap
  yoksa 0.7.2 davranisi aynen (not + yalnizca Kismet).
- `assetdeep` route: kardes .usmap eslestirme (?usmap=<id> acik / ayni
  parentId'de en son gecerli / parent'sizda en son gecerli - meta'da
  explicit/sibling/recent ayrimi) + ?meta=1 hizli uç nokta.
- UI (AssetDeepTab): teal rozet ".usmap eslesti: <dosya> (N struct)" /
  amber rozet "unversioned: .usmap bulunamadi"; eslesmede 48-export ozet
  kepenkini asan tam agac arka planda getirilir.

**Kepenler/durst:** header 4096 fragment, bag 5000 prop, toplam 200k prop,
derinlik 12, array gosterim 4096, map 2048, text arguman 64, soft path 100k;
bilinmeyen usmap tipi / sema eksigi -> yuruyus kesilir + note (asla throw).

**Dogrulama:** scripts/verify-unversioned.ts 30 PASS / 0 FAIL (fragman+maske+
ozel struct+array+Byte+super zinciri; usmap-yok ve tag'li-regresyon testleri);
verify-kismet-usmap.ts 38 PASS; canli API e2e (meta + tam yuruyus 7 prop
birebir).

---

### 1.38 D-4 faz 3 (0.7.4): WebGL mesh onizleme - UE StaticMesh render data + GLB/OBJ + three.js (YENI - TAMAMLANDI)

Oneri havuzu 2.4-D'nin son acik maddesi (6-depo entegrasyonu D-1..D-6
tamamlandi). Upstream dogrulamasi 0.7.4'te birebir yapildi (kod kopyalamasi
yok, format davranisi referans): FabianFG/CUE4Parse (Snooper/FModel'in parse
katmani) `UStaticMesh.cs` (post-props: strip bayraklari + bCooked + BodySetup
+ NavCollision + LightingGuid + Sockets), `FStaticMeshRenderData.cs` (LODlar +
numInlinedLODs + nanite strip + inline representations + distance field),
`FStaticMeshLODResources.cs` (yeni format bIsLODCookedOut/bInlined +
SerializeBuffers; legacy SerializeBuffersLegacy), `FStaticMeshSection.cs`
(bForceOpaque 4.25+/bVisibleInRayTracing 4.26+/bAffectDistanceFieldLighting
UE5.1+), `FStaticMeshVertexBuffer.cs` (bulk tangents/texcoords + dolgu kurali
NumVertices + NumTexCoords % 2), `FRawStaticIndexBuffer.cs` (is32bit + bulk +
HasShouldExpandTo32Bit), `FPositionVertexBuffer.cs` (3f; LWC'de bile float),
`FColorVertexBuffer.cs`, `FPackedNormal.cs` (XOR 0x80808080, 4.20+),
`FPackedRGBA16N.cs` (XOR 0x8000), `FWeightedRandomSampler.cs`, bulk basligi
(FByteBulkDataHeader). Epic FileVersionUE4 esikleri 3 bagimsiz kaynaktan
capraz-dogrulandi (Gildor UEViewer UE4Version.h + CUE4Parse ObjectVersion +
UAssetAPI UE4VersionToObjectVersion): TemplateIndex_IN_COOKED_EXPORTS = 508,
STRUCT_GUID = 441, PROPERTY_GUID = 503, INNER_ARRAY_TAG = 500,
ENGINE_VERSION_OBJECT = 336 (ueasset.ts'deki eski yanlis 226/365/372/416/335
degerleri duzeltildi - 4.0-4.12 paketlerde export giris kaymasi onlendi).
Custom version GUID'leri paket ozetinden okunur (FRenderingObjectVersion /
FEditorObjectVersion / FUE5ReleaseStreamObjectVersion - Ar.CustomVer birebir;
unversioned'ta surum->release dusus tablosu).

**Web platformu:**

- **mesh.ts (YENI):** StaticMesh render data tam yuruyusu - export onu + LOD
  kaynaklari (bolumler, pozisyon 3f, tangent stream dusuk/yuksek, texcoord
  half/f32 + dolgu, renk, ana/reversed/depth-only/reversed-depth/wireframe/
  adjacency index bufferlari, RT bulk atlama, WeightedRandomSampler'lar,
  non-inlined LOD bulk basligi; nanite/kartlar/distance field: strip ise temiz
  atlama, degilse durust durus). Kepenkler: 8 LOD / 512 bolum / 4M vertex /
  12M index / 512MB bulk; asla-throw. probeMeshExports (hafif tarama).
  SkeletalMesh: tespit + durust not (faz 3b ayri tur).
- **GLB yazici:** binary glTF 2.0 (POSITION/NORMAL/TEXCOORD_0 accessors +
  min/max, bolumler primitive, u16/u32 index, 4-B hiza) + **OBJ yazici**
  (v/vt/vn + g/usemtl/f).
- **/api/uploads/[id]/mesh route:** kardes .uexp eslestirme (parentId grubu /
  en-yeni) + birlesik akis (UAssetAPI) + kardes .usmap + format/lod/export/
  newformat/full paramlari (400k vertex viewer kepenki).
- **ueasset.ts:** export girişlerine dataPos (property yuruyusu bitisi) +
  export tablosu turetiminde GEVSEK mod (cooked'ta export verisi .uexp'e
  tasiyor; split yuklemede Asset/Mesh tespiti artik calisir) + ozet custom
  version yakalama + esik duzeltmesi.
- **UI:** "Mesh" sekmesi (three.js WebGL goruntuleyici: orbit, wireframe,
  bolum gorunurlugu, Z-up->Y-up, otomatik cerceveleme, 8-renk palet) +
  istatistikler + LOD/bolum tablolari + durust notlar + GLB/OBJ indirme;
  dinamik import (ssr:false). Analiz hattinda meshProbe ozeti.

**Dogrulama:** scripts/verify-mesh.ts 32 PASS / 0 FAIL (UE4.27 yeni format
birebir kup + GLB/OBJ; .uasset+.uexp split; UE5.3 nanite-strip; UE4.22 legacy;
probe regresyon). Regresyon: verify-unversioned 30 PASS, verify-kismet-usmap
38 PASS. Canli API: JSON/GLB/OBJ 200 + pozisyonlar birebir; agent-browser
u2e (canvas render, wireframe, bolum gorunurlugu, mobil 390x844, footer,
konsol hatasiz).

---

### 1.39 D-4 faz 3b (0.7.5): SkeletalMesh tam serilestirme - ref-skeleton + skin weights + GLB skin (YENI - TAMAMLANDI)

D-4'un SON acik maddesi (faz 3b "SkeletalMesh tam serilestirme - ayri arastirma
turu"). Upstream dogrulamasi birebir kaynak incelemesiyle yapildi (kod kopyalamasi
yok, format davranisi referans) - FabianFG/CUE4Parse master:
`USkeletalMesh.cs` (post-props sirasi: strip bayraklari + ImportedBounds
(FBoxSphereBounds, LWC farkindali) + SkeletalMaterials (raw dizi; EditorVer
RefactorMeshEditorMaterials + CoreVer SkeletalMaterialEditorDataStripping 4.25+
imported-slot bayragi + RenderingVer TextureStreamingMeshUVChannelData
FMeshUVChannelInfo) + FReferenceSkeleton (FMeshBoneInfo: FName+ParentIndex;
BoneColor [SKELMESH_DRAWSKELTREEMANAGER, REFERENCE_SKELETON_REFACTOR) araligi;
STORE_BONE_EXPORT_NAMES editor-only export adlari; FTransform pozlari
(FQuat+FVector+FVector, FReal=LWC'de double); name->index map 310+)),
`FStaticLODModel.cs` (SerializeRenderItem: strip + bIsLODCookedOut/bInlined +
RequiredBones + Sections + ActiveBoneIndices + buffersSize + SerializeStreamedData
[indices (FMultisizeIndexContainer), FPositionVertexBuffer, FStaticMeshVertexBuffer,
FSkinWeightVertexBuffer, FColorVertexBuffer, adjacency (UE5Release <
RemovingTessellation), FSkeletalMeshVertexClothBuffer (CompactClothVertexBuffer
10+), FSkinWeightProfilesData, ray tracing (4.27+: UE5.6+ offline header,
oncesi SkipFixedArray(1)), morph vertex info buffers (UE5SpecialProject >=
SerializeSkeletalMeshMorphTargetRenderData; tum UE5 dusus), vertex attribute map
(UE5Main >= SkeletalVertexAttributes 113; 5.3+), half edge buffer (Fortnite >=
SkeletalHalfEdgeData 134; 5.4+)] + SerializeAvailabilityInfo meta atlama +
SerializeRenderItem_Legacy [< 4.24: sections -> indices -> active/required bones
-> buffers -> adjacency -> cloth -> profiles] + UE5.5+ NaniteResources durust
durus), `FSkelMeshSection.cs` (SerializeRenderItem: MaterialIndex i16 + BaseIndex +
NumTriangles + RecomputeTangentCustomVersion bool/mask + bCastShadow (EditorVer
RefactorMeshEditorMaterials) + bVisibleInRayTracing (UE5Main
SkelMeshSectionVisibleInRayTracingFlagAdded 54; 5.0+) + BaseVertexIndex +
ClothMappingDataLODs (UE5Release AddClothMappingLODBias 15: tek/katmanli) +
BoneMap u16[] + NumVertices + MaxBoneInfluences (UE5Main SkeletalMeshUnifiedBoneMap
123 packed; 5.8+) + CorrespondClothAssetIndex + FClothingSectionData (FGuid+i32,
20B) + DupVert bloklari (UE4.23 class-strip(1)) + bDisabled (ReleaseVer
AddSkeletalMeshSectionDisable 12; 4.19+)), `FSkinWeightVertexBuffer.cs` (3 duzen:
< 4.24 bExtra+numVertices; 4.24-4.26 +Stride; 4.26+ UnlimitedBoneInfluences
(AnimVer 5) bVariable+maxInf+numBones+numVertices+16bitBoneIndex(AnimVer 4)+
16bitBoneWeight(UE5Main IncreasedSkinWeightPrecision 90; 5.2+) + ham blob bulk +
lookup strip+numLookup+bulk u32 (degisken: offset=Lookup[i]>>8, adet=Lookup[i]&0xFF);
FSkinWeightInfo: inf x (u8|u16 idx + u8|u16 wt)), `FSkinWeightInfo.cs`,
`FMultisizeIndexContainer.cs` (dataSize u8 2/4 + KEEP_SKEL_MESH_INDEX_DATA 283
oncesi bOldNeedsCPUAccess), `FReferenceSkeleton.cs`, `FMeshBoneInfo.cs`,
`FSkeletalMaterial.cs`, `FMeshToMeshVertData.cs` (3xFVector4(FReal=LWC'de
32B)+short[4]+Weight+Padding: UE4 64B / UE5 LWC 112B), `FClothingSectionData.cs`,
`FSkeletalMeshVertexClothBuffer.cs` (FClothBufferIndexMapping + AddClothMappingLODBias
LODBiasStride), `FSkinWeightProfilesData.cs` + `FRuntimeSkinWeightProfileData.cs`
(SKINWEIGHT_PROFILE_DATA_LAYOUT_CHANGES 519: 4.26+ BoneIDs/BoneWeights/NumWeights),
`FSkeletalMeshAttributeVertexBuffer.cs` (4x i32), `FSkeletalMeshHalfEdgeBuffer.cs`
(2x int dizi), `FMorphTargetVertexInfoBuffers.cs` (packed blob + FVector4 min/max
+ batch offsetleri + NumTotalBatches + precision'lar) + Versions/* esikleri
(FSkeletalMeshCustomVersion GUID D78A4A00 Get() dususleri, FAnimObjectVersion,
FUE5MainStreamObjectVersion Get() dususleri, FFortniteMainBranchObjectVersion,
FReleaseObjectVersion, FRecomputeTangentCustomVersion, FCoreObjectVersion,
FUE5SpecialProjectStreamObjectVersion) + VersionContainer.cs bool haritasi
("SkeletalMesh.UseNewCookedFormat" = Game >= GAME_UE4_24;
"SkeletalMesh.HasRayTracingData" = >= UE4.27;
"SkeletalMesh.KeepMobileMinLODSettingOnDesktop" = false).

**Web platformu:**

- **mesh.ts (faz 3b):** parseUassetMesh SkeletalMesh yolu - parseSkeletalRenderData
  (post-props ust yuruyus: strip + ImportedBounds + SkeletalMaterials raw +
  FReferenceSkeleton + bCooked + LOD'lar + numInlinedLODs/numNonOptionalLODs +
  dummyObjs + bEnablePerPolyCollision BodySetup; eski model formati < 4.19 ve
  editor-stripped-degil paketlerde durust durus), parseSkelSectionRenderItem,
  parseMultisizeIndexContainer, parseSkinWeightVertexBuffer (3 duzen + degisken
  influens lookup acilimi), parseSkelStreamedData (13 asamali birebir yuruyus),
  skipSkelAvailabilityMeta (FSkinWeightVertexBuffer.MetadataSize birebir + cloth
  meta + profile adlari + UE5.6 RT header), buildInfluences (ham ciftleri 4-slot
  normalize: agirlik en-yuksek 4 secim + BoneMap uzerinden ref-skeleton joint
  cozumu - CUE4Parse MeshLodDto.SkeletalMesh.cs yontemi). MeshVersionGates'e
  skelCustom/animVer/ue5MainVer/fortniteVer/releaseObjVer/recomputeVer/coreVer/
  specialVer/useNewSkelCookedFormat/filterEditorOnly (PACKAGE_FilterEditorOnly)
  eklendi; 8 yeni custom version GUID. Kepenkler ayni; asla-throw korunur.
- **GLB skin:** JOINTS_0 (u16 VEC4) + WEIGHTS_0 (f32 VEC4) accessors + skins[0]
  (inverseBindMatrices MAT4 - bind pozlardan global zincir tersi; kolon-major)
  + bone node hiyerarsisi (translation/rotation/scale + children) + mesh
  node'larina skin baglama. meshToGlb tip kontrolu: bones+bonePoses+influences
  tutarliligini zorunlu kilar.
- **/api/uploads/[id]/mesh route:** view'e bones/materials/bounds +
  bonePosesB64 (kemik basina 10 f32) + influencesB64 (joints u32-view + weights)
  ekledi; vertex kepenkinde influences es-kesim; mesh ozetine boneCount/
  materialCount/hasSkin.
- **UI (mesh-viewer.tsx):** iskelet bind-poz ustu cizim (THREE.Bone hiyerarsisi
  + SkeletonHelper, mesh ile ayni Z-up->Y-up), "Iskelet" acma/kapama dugmesi,
  ref-skeleton bone listesi (scrollable, max-h-40), skin ozeti (maks influens/
  cok-influenslu vertex sayisi), bolum etiketlerinde numSectionVertices/bDisabled.
  analyzer.tsx MeshPanel: SkeletalMesh rozetleri (kemik/materyal/skin) + tab
  kosulu skeletal de kapsiyor + MeshApiPayload genisletildi.

**Dogrulama:** scripts/verify-skeletal.ts 41 PASS / 0 FAIL (F1 UE4.27 yeni format
birebir: 8v/12t, 2 kemik root/child, boneMap joint cozumu, agirlik normalize,
GLB skins/JOINTS_0/WEIGHTS_0/IBM/bone-node'ler; F2 .uasset+.uexp split; F3
UE5.3 LWC double FTransform + yeni weight duzeni + morph bayragi; F4 UE4.22
legacy SerializeRenderItem_Legacy + eski weight duzeni + FColorVertexBuffer).
Regresyon: scripts/verify-mesh.ts 32 PASS / 0 FAIL. tsc/eslint temiz.

---

### 1.40 B-1 + B-2 (0.7.6): macOS mach_vm_read okuma katmani + pidfd tabanli PID-reuse guvenli attach (YENI - TAMAMLANDI)

CROSSPLATFORM.md 5.3'te acik kalan son iki okuma-katmani maddesi (B-3 macOS /
B-4 pidfd; oneri havuzu B-1/B-2) tek turda kapatildi. Iki backend de mevcut
IMemoryReader sozlesmesini (Read/Write/Modules/MainModuleBase/TargetName/
IsOK/LastError + inert-reader fabrika davranisi) birebir korur:

- **B-2 pidfd (Linux; sandbox'ta birebir dogrulandi):** CreateProcessReader
  PID-reuse guvenli hale getirildi — "coz -> pin -> re-verify" dongusu:
  pidfd_open (man 2; kernel 5.3+, x86-64 SYS=434) tutamaci proses nesnesine
  kilitler; tutamac kapanana kadar pid adres-alanina geri dagitilmaz.
  pid modunda ESRCH -> "has already exited (pidfd_open ESRCH)" aciklayan
  hata; isim modunda pin sonrasi cmdline tekrar dogrulanir (4 deneme,
  pin arasinda oldu/yok oldu -> tarama tazeleme). ProcLinuxReader pidfd'yi
  fabrikadan SAHIPLENER (destructor kapatir); IsOK() pidfd poll(POLLHUP)
  ile — task cikisi zombie/reap durumundan BAGIMSIZ bildirilir (systemd
  kanonu); belirsiz poll hatasinda "yasiyor" kabul (yanlis-negatif oturumu
  oldurur, gercek Read'ler zaten zarif hata verir). Eski kernelde ENOSYS ->
  klasik yola dustu (davranis korundu; Log::Info notu). Attach logu:
  "pidfd-pinned attach (PID-reuse safe; kernel 5.3+)".
- **B-1 MachReader (macOS; yeni `#elif defined(__APPLE__)` dali):**
  task_for_pid + mach_vm_read_overwrite okuma dongusu (kismi okuma
  tamamlandirmali; unmapped -> sifir-doldur + LastError, Linux dalıyla
  ayni sozlesme); Write = sayfa tabanli mach_vm_region(VM_REGION_BASIC_INFO_64)
  sorgusu + mach_vm_protect(VM_PROT_WRITE|VM_PROT_COPY) + sayfa-parcali
  mach_vm_write + best-effort koruma geri koyma (Windows VirtualProtectEx
  onarim deseni); Modules = proc_pidinfo(PROC_PIDREGIONPATHINFO) bolge
  yuruyusu — Linux maps politika kopyasi (path'i olan VE en az bir
  VM_PROT_EXECUTE bolgesi = modul; salt-veri eslemeler atlanir; min-bas/
  max-son sinirlari; 512 modul + 65536 bolge kepenki); MainModuleBase =
  proc_pidpath eslesen ilk bolge (fallback ilk calisir bolge); TargetName =
  proc_pidpath basename; IsOK = pid_for_task (olu task portu basarisiz;
  porta tutunan proses nesnesi baska pid'e donemez — PID-reuse kaygisiz).
  CreateProcessReader/ListLiveProcesses proc_listpids(PROC_ALL_PIDS) +
  proc_pidpath taramasi; GameAssembly/-Shipping/UnrealEditor ipucu
  kurallari Linux daliyla ayni. Yetki gercegi: SIP acikken root +
  com.apple.security.cs.debugger entitlement'li IMZALI binary gerekir;
  KERN_FAILURE'da aciklayan LastError. Sinir: sandbox Linux'tur — macOS
  dali burada DERLEMEZ; statik kontrol + kullanim dogrulamasi kullanici
  macOS makinesinde (CROSSPLATFORM.md 4).
- Harness genislemesi (proclinux_harness): pidfd_open kernel yetenegi +
  canli-proses poll sessizligi + isim-cozumleme (scan->pin->re-verify;
  fork-kopya cookie okumasi — FindPidByCmdline cocuga gider cunku kendi
  prosesi atlanir, cocuk ayni cmdline tasir) + olu-proses inert-reader
  sozlesmesi (IsOK false + LastError dolu).

**Dogrulama:** tests/proclinux_harness.cpp 57/57 PASS (48 eski + 9 yeni:
pidfd_open destekli, poll sessizligi, isim-cozumleme x4, olu-proses x3).
Tam motor derlemesi temiz (zydis vendor 26 C objesi c11 + C++20 link;
--modules tablosu degismez). Canli smoke test: `--pid <live>` →
"pidfd-pinned attach (PID-reuse safe; kernel 5.3+)" logu + ELF snapshot
hatti aynen.

---

### 1.41 B-7 (0.7.6): Save sema cikarimi v2 - alan-kaydirma korelasyonu (YENI - TAMAMLANDI)

Oneri havuzunun son uygulanabilir kalemi: "farkli oyun kayitlarindan
alan-kaydirma korelasyonu (binfold GUID'leri save chunk'larina)". BinFold'un
WARP fonksiyon GUID'lerinin save-chunk karsiligi web tarafinda gerceklesti
(kod ozgun, sifir bagimlilik; rsync/librsync kaydirilabilir-adler semantiği
davranis referansi):

- **Algoritma (kaymaya-dayanikli esleme):** A tarafi 64-bayt sabit grid
  bloklari -> zayif (adler-32) + guclu (FNV-1a 32) cift parmak izi haritasi;
  B tarafi HER bayt ofsetinde kaydirilabilir adler-32 penceresi + zayif
  eslesmede guclu FNV dogrulamasi. Bicerik N bayt kaymis olsa bile eslesme
  bulunur (sabit-grid eslemede kayma her seyi bozardi — alan kaydinin
  tespiti tam olarak buradan gelir). Sabit-delta cift zincirleri bolgelere
  birlesir; tum-bir-bayt "boring" dolgu bloklari (0x00) haritaya alinmaz.
  Ince grid: <= 256 KB dosyalar icin blok 16 (alt-blok kaymalar ve kucuk
  save'ler icin); buyuklerde 64. Kanit kurallari: kayma (shift != 0)
  karari icin zincirde en az 2 pencere sarti (tek 16-B pencere kaymasi
  serilestirme tekrarlarinin bayt tesadufu olabilir; shift=0 tekil bloklar
  gecerli).
- **Bosluk isleme:** eslesmeyen B araliklari (bolge aralari VE son kuyruk)
  bagli deltalarıyla A'daki es konumla karsilastirilir; kaynak gecersizse
  veya zaten baska bir eslesme tarafindan kaplandisa "added"; degilse ortak
  on/son baytlar kirpilarak tam-kayma vs yerinde-degisim ayrıştırilir
  (kirpilan delta-0 kanatlari semantik olarak "same"). A'da es kalmayanlar
  "removed".
- **Siniflar:** same / shifted (delta = bStart - aStart; pozitif = icerik
  B'de sonraya) / changed / added / removed + kayma histogrami (top-8 delta,
  bayt agirlikli) + benzerlik % (same+shifted)/max(size).
- **Entegrasyon:** `src/lib/analysis/savecorrelate.ts` (modul),
  `POST /api/uploads/[id]/savecorrelate?otherId=<id>` (API),
  `src/components/save-correlate.tsx` + Save Editor sekmesi altindaki
  "Alan Kaydirma Korelasyonu" karti (yukleme secici, istatistik cipleri,
  kayma histogrami, kaydirilabilir bolge tablosu max-h-96). Girdi capi
  32 MB (save editor ile uyumlu).
- **Kullanim:** ayni oyunun iki surum kaydini karsilastir -> yeni surum
  alan eklediginde hangi bolumlerin kac bayt kaydigini (delta), yerinde
  degisenleri ve ekleneni gor -> save editorun path tabanli duzenleme
  semasini yeni surumlere tasinabilir kilar.

**Dogrulama:** scripts/verify-savecorrelate.ts **37/37 PASS** (F1 ozdes,
F2 16-bayt alan ekleme -> shifted delta +16, F3 100-bayt yerinde degisim,
F4 sona ekleme, F5 kisaltma, F6 0x00 dolgu kenari yanlis-pozatif yok,
F7 kayma+degisim birlikte, F8 hata yollari; rollout ~22 ms). Uc iterasyon:
(1) kaydirilabilir adler-32 guncellemesinde sabit -1 eksikti (birebir
sayisal dogrulama [5,0,0]->[0,0,7] b: 18->10 ile duzeltildi); (2) delta-0
kirpma kanatlari "shifted" yerine "same"; (3) ince grid + son-kuyruk
bosluk-isilemesi + tekil-nonzero-zincir filtresi — gercek save cifti
(232/294 B GVAS, Health degisimi + NewField ekleme) uzerinde: changed=2 B
(float degeri, delta 0, bayt-birebir) + added 94 B (yeni alan) + shifted
40 B delta +62 (bGodMode+None, ekleme uzunlugu) + removed 32 B. tsc/eslint
temiz.

---

### 1.42 B-3 (0.7.7): eBPF/kprobes salt-okunur telemetri modulu (YENI - TAMAMLANDI)

Oneri havuzu B-3: "eBPF/kprobes salt-okunur telemetri (kernel 5.x+ arac
gerektirir)". Sifir-bagimlilik motor modulu olarak gerceklesti
(`src/telemetry/Telemetry.h/.cpp`, modul `telemetry` 0.1.0; arastirma/tasarim:
`docs/TELEMETRY.md`): linux/bpf.h / perf_event.h / libbpf YOK — minimal UAPI
alt kumesi header'da static_assert'li (bpf_cmd/map_type/prog_type/helper id,
bpf_insn 8 B, bpf_attr LP64 alt kumesi 20/32/48 B, perf_event_attr VER0 64 B,
x86-64 SYS_bpf=321 / SYS_perf_event_open=298 fallback'li).

- **Iki backend:** (a) `tracefs-kprobe` — kprobe_events'a `p:dp_telm_<n>
  <symbol>` yazma + `events/kprobes/<name>/enable` + trace_pipe reader thread
  (O_NONBLOCK + poll 100 ms dilimleri) + ParseTraceLines toplama + `-:<name>`
  kalici temizleme; (b) `eBPF(kprobe)` — BPF_MAP_TYPE_ARRAY harita + elle-
  assemble BPF_PROG_TYPE_KPROBE sayac programi (map_lookup_elem -> BPF_XADD
  veya map_update_elem kurulumu; ~22 insn, atlama ofsetleri pc+1+off; opkod
  aritmetigi 0xB7/0xBF/0x07/0x0F/0x15/0x05/0x95/0x85/0x7B/0x62/0xC3/0x79/0x18
  static_assert ile kanitli) + bpf(BPF_PROG_LOAD, license="GPL",
  kern_version=uname) + verifier-log'lu hata metni.
- **Attach (libbpf'siz resmi yol):** tracefs event id
  (`events/kprobes/<name>/id`) -> perf_event_open(PERF_TYPE_TRACEPOINT=2,
  attr.size=64, disabled=1) CPU basina (pid=-1, cpu=N) ->
  ioctl(PERF_EVENT_IOC_SET_BPF) -> ENABLE -> pencere -> DISABLE -> read()
  toplam -> BPF_MAP_LOOKUP_ELEM sayac -> droppedEstimate = total - counted.
  perf ioctl degerleri asm-generic _IOC kodlamasiyla: ENABLE=0x2400,
  DISABLE=0x2401, SET_BPF=0x40042408 (_IOW('$',8,__u32); ham 0x2408 degil —
  yon+boyut bitleri zorunlu).
- **Kapsam:** yalniz SAYAC telemetri — program ctx dereference/arguman okuma
  yapmaz (verifier-safe), salt-okunur, anti-cheat bypass DEGIL (CAPABILITIES
  §3 ile ayni not). Event adi deseni dp_telm_<n>; yaratma oncesi `-:<name>`
  best-effort leftover temizligi; kallsyms dogrulamasi best-effort
  (kptr_restrict uyarisi).
- **CLI:** `--kprobe <spec>` (tekrarlanir; sembol veya sembol+0xNN),
  `--kprobe-mode <auto|bpf|tracefs>` (default auto),
  `--kprobe-ms <n>` (1..60000, default 2000), `--kprobe-json <file>`.
  modes sayacina girdi (--kprobe tek basina bir mod; --kprobe-json/--kprobe-ms/
  --kprobe-mode yardimci bayrak). Auto bozulma zinciri: bpf probe ->
  eBPF -> tracefs -> birlesik aciklamali hata (CAP_BPF / tracefs root /
  container sandbox).
- Platform kapilama: modul Windows/macOS'ta da DERLENIR (CMake glob);
  Run() non-Linux'ta ok=false + "telemetry requires Linux" (ProcessReader
  platform gating deseni). Non-Linux'ta saf fonksiyonlar
  (ParseTraceLines/BuildReport/BuildJson) tam calisir.

**Dogrulama:** tests/telemetry_harness.cpp **59/59 PASS** (ParseTraceLines
klasik/common_pid/bozuk satir + pid kumeleri; UAPI sabitlerinin calisma-
zamani aynasi; BuildReport satir/toplam; BuildJson alan/escape; Run()
yetkisiz-konteyner temiz-basarisizlik sozlesmesi + bos probe listesi).
Tam motor derlemesi temiz (zydis vendor 31 C objesi c11 + C++20 link;
--modules tablosuna telemetry satiri eklendi). Canli smoke (sandbox,
uid!=root, tracefs yok): `--kprobe __x64_sys_openat --kprobe-ms 300` ->
"eBPF backend failed ... falling back to tracefs" uyarisi + birlesik hata,
~1 sn, asla askida kalmaz. **bpf()/tracefs ayrıcalikli yolu sandbox'ta
kapali; kullanici makinesinde (kernel 5.x+, root/CAP_BPF) dogrulama
beklenir** — B-1 macOS ornegindeki gibi durlust not.

---

### 1.43 B-9 (0.7.7): GNames saglik metrikleri + SDK tip denetimi (YENI - TAMAMLANDI)

Oneri havuzu B-9: "GNames cikarma + veri tipi denetimi adimlarinin 2.2
kapsamina genisletilmesi" (2.5'teki ilk onay-bekleyen not). Arastirma sonucu
kapsam iki parcaya indirildi:

**Zaten vardi (arastirma bulgusu - tekrar YAZILMADI):**
- `src/ue/NameArray.cpp`: FNamePool (UE4.23+) + legacy TNameEntryArray
  (4.20-4.22) parsing, "None" anchor giris dogrulamasi, printable-oracle,
  XOR-32 anahtar kurtarmasi + sifreli-havuz tespiti (CAPABILITIES 1.25).
- `src/sig/SigFinder.cpp:58-67`: 5 FNamePool aday imzasi (UE4/UE5 karisik).
- `src/core/DataType.*`: merkezi veri tipi kayit sistemi (types 0.5.1) -
  decode/encode katmani zaten vardi; tip denetimi baska bir acikti.

**Eksikti (yeni eklendi):** dump ciktilari uzerinde duzen denetimi yoktu -
SDKGenerator alan kaydirma bosluklarini dolduruyor ama cakisma/hizalama/
cozulemeyen-tip tespiti raporlamiyordu; GNames cikisi icin de
count/unique/None-anchor ozeti yoktu.

- **`src/dump/TypeAudit.h/.cpp` (dump::dump, SAF std include - harness
  yalnizca bu dosyayi linkler):**
  - `ResolveFieldSize`: birincil kaynak bellekten okunan
    `ElementSize * ArrayDim`; okunamadiysa kanonik UE tablosu (NameProperty=8
    [FName i32+i32, 4.23+ havuz yapisi dahil], ObjectProperty/ClassProperty=8,
    skalerler 1/2/4/8). FString/FText/container/struct boyutlari TAHMIN
    EDILMEZ - "unknown" listelenir (sessiz tahmin yok ilkesi).
  - `RunStructAudit` denetimleri: (a) tip cozulebilirlik; (b) ofset
    cakismalari - ayni ofset bitfield-bool kumesi TEK 1-bayt span olarak
    birlestirilir (UE bool bit paketleme; EmitMembers kuraliyla ayni);
    (c) bosluk sayimi (ara + PropertiesSize kuyrugu; super boyutu bilinmiyor
    iken baslangic boslugu uyari, sayim degil); (d) hizalama uyarilari
    (skalerlerde dogal hizalama cap 8; yapilandirilmis tiplerde evrensel
    4-bayt taban - 16B float yapilari 4-hizali oldugu icin pow2-floor yanlis
    pozatif uretmez); (e) span > beyan edilen PropertiesSize mismatch.
  - `ComputeNameHealth`: count / printable% / unique% / None-anchor
    (havuz girdisi 0 "None" oraginin cikti-uzerinde aynasi).
  - Cikti: `TypeAuditReport` -> `BuildText()` (binfold rapor deseni, hizali
    [STATUS] tablo + summary; metinde ilk 64 struct) + `BuildJson()`
    (elle serilestirilmis, `{"format":"dumperpro-type-audit","version":1}`,
    stabil alan adlari, JSON escape'li).
- **CLI:** `--type-audit` - mod DEGIL, UE dump hattini (process/pid/file/
  device) guclendiren bayrak. Dogrulama: graph/flow alt-bayraklari deseni -
  --hex/--graph/--cfg/--flow/--graph-xref/--serve/--bindiff/--asm/--kprobe/
  --metadata/--rsp ile birlesemez; dump hedefi olmadan hata. `--no-sdk` ile
  de calisir (denetim yalnizca GObjects alan tablolarini okur). Cikti:
  stdout TYPE AUDIT REPORT + `<out>/type_audit.json` yan dosyasi;
  `result.json` artifacts listesine "type_audit.json" eklenir. names-only
  kismi cikis yolunda acikca "skipped" uyarisi verir.
- **Her zaman-acik satir:** "Names parsed" sonrasi `GNames health: count=...
  printable=...% unique=...% None-anchor=yes/no` (Log::Info; ucuz O(n)).
- **Registry:** `types` 0.5.1 -> 0.5.2 (+ "--type-audit" aciklamasi);
  BuildTable satir tamponu 128 -> 256 (uzun aciklama snprintf truncation
  ile sonraki satirla birlesiyordu - dogrulamada yakalandi).
- **Glue:** main.cpp `CollectTypeAuditInputs` UEContext/ObjectArray uzerinden
  UClass + UScriptStruct alan tablolarini toplar (SDKGenerator gezinti
  kurallari; 20000 struct / 512 alan kepeni).

**Dogrulama:** tests/typeaudit_harness.cpp **109/109 PASS** (boyut cozucu
tablosu; all-ok/unknown/cakisma/bosluk/bitfield-kume/hizalama/kalitim-bolgesi/
exceeds/baslangic-boslugu uzeleri; AuditAll toplamlari; NameHealth
printable/unique/None uzeleri; BuildText/BuildJson substring + escape + kepen
denetimleri). Tam motor derlemesi temiz (zydis vendor 31 C objesi c11 +
C++20 link; **sifir uyari**, TypeAudit/ModuleRegistry/main degerisiklikleri
dahil). Regresyon: telemetry harness 59/59, xref harness 44/44 (degisiklik
yok). Uc-uca sentetik UE dump smoke'u YOK: mevcut fixtures (graph_test.dll vb.)
UE GObjects calisma-zamani durumu tasimaz (1b dersi: cold image); --type-audit
canli hedefte/kullanicinin dump dosyasinda sinanacak.

---

## 2. YAPILACAKLAR (yol haritasi)

### 2.1 Kisa vade
- [x] OAT/VDex dosyalari icin temel header parse - **TAMAMLANDI** (bkz. 1.10)
- [x] IL2CPP modu: global-metadata.dat parse (Il2CppDumper hizasi,
      metadata-yalniz; docs/REFERENCES.md 12.1) - **TAMAMLANDI** (bkz. 1.9)
- [x] JSON cikti secenekleri (dump formatlari icin makine-okur semalar)
      - **TAMAMLANDI** (bkz. 1.11)
- [x] `--serve` icin eszamanli yuklemeler (thread havuzu) - **TAMAMLANDI**
- [x] IL2CPP binary eslestirmesi: libil2cpp.so/GameAssembly.dll icinden
      Il2CppType tablosu + CodeRegistration/MetadataRegistration taramasi
      (metod native adresleri, tam dump.cs) - Il2CppDumper'in ikinci yari
      - **TAMAMLANDI** (bkz. 1.13)
- [x] AXML manifest cozumlemesi gercek AOSP agac modeliyle (chunk yuruyusu +
      string havuzu + agac + Res_value) - **TAMAMLANDI** (bkz. 1.17)
- [x] Dummy DLL uretimi (Il2CppDumper hizasi; yonlendirilebilir C#
      assembly yazici gerektirir) - **TAMAMLANDI** (orta vade 2.2'de
      gerceklesti; bkz. 1.22 ECMA-335 AsmWriter - bayat kisa-vade
      satiri kapatildi, kayit 2.2'de)
- [x] metadataUsages string->adres baglamasi (slot cell VA + literal degerleri)
      - **TAMAMLANDI** (kod ilk surumden beri tam: metadata list/pair decode v19..
      24.5, 6 usage tipi cozumu, il2cpp_usages.txt + script.json ScriptMetadata;
      bu turde dogrulandi, checkbox guncellendi)
- [x] Hex modu icin tarayici tabanli GUI (--serve entegrasyonu)
      - **TAMAMLANDI** (bkz. 1.18: /api/hex/* endpoint'leri + gomulu sayfa
      "Hex Duzenleyici" bolumu; CLI --hex tam yetenegini koruyor)
- [x] Cagri grafigi (dosyada API'ler/bagli yollar/cagiran-cagrilan, adresli
      graph ciktimi: dot/json/csv/txt) - **TAMAMLANDI** (bkz. 1.27)
- [x] Program akis izi (acilis -> kapanis sirali, fonksiyon/dizin/string/
      cagiri/hesaplama aciklamali) - **TAMAMLANDI** (bkz. 1.28)
- [x] Windows-disi sistem API arastirmasi + ilk kod adimi (Linux
      /proc/<pid>/mem okuma katmani) - **TAMAMLANDI** (bkz. 1.29 +
      docs/CROSSPLATFORM.md)
- [x] String/API xref ters indeks + `--graph-xref <sorgu>` (oneri havuzu
      B-5 + A-4) - **TAMAMLANDI** (bkz. 1.30: veri bolumu tam dize havuzu +
      rip-goreli referans taramasi + api ters indeks; xref.{txt,json,csv};
      xref_harness 44/44 PASS)
- [x] Anti-cheat/packer koruma raporu genisletmesi (oneri havuzu B-6) -
      **TAMAMLANDI** (bkz. 1.31: 15 anti-cheat imzasi + anti-debug API
      tespiti + genisletilmis packer bolum imzalari + web hizalamasi)
- [x] process_vm_readv iovec toplu okuma ile ModuleImage snapshot
      hizlandirma (oneri havuzu A-1 / CROSSPLATFORM 5.3 B-1) -
      **TAMAMLANDI** (bkz. 1.32-A1: IMemoryReader::ReadScatter + ProcLinux
      process_vm_readv 1024-iovec batch + 64x1MB snapshot batch'i + delikte
      sayfa-granular toparlama; proclinux harness 48/48)
- [x] ELF dump hatti: --process Linux'ta ELF ana modul snapshot -> UE4SO
      tarzi cikti (oneri havuzu A-2 / CROSSPLATFORM 5.3 B-2) -
      **TAMAMLANDI** (bkz. 1.32-A2: IsElfImage hatti + RunElfDumpMode
      (_mapped.so + elf_report.txt + result.json) + ParseElfMapped/
      ParseElfDynSymMapped (phdr + PT_DYNAMIC, DT_HASH/GNU_HASH); e2e sleep
      PIE exe 69 dynsym + libc.so 1.90 MB 3162 dynsym)
- [x] Cagri grafigi/xref icin PE32 (x86) destegi (oneri havuzu A-3) -
      **TAMAMLANDI** (bkz. 1.33: PEFile 0x10B magic + 4-B thunk/IAT +
      TLS32; CallGraph x86 dali - FF 15 mutlak slot + push imm32/A1/8D/8B
      dize ref'leri; Xref x86 dali; graph harness 60 -> 98 check 98/98
      PASS, xref 44/44 regresyon)

### 2.2 Orta vade
- [x] Dummy DLL uretimi (Il2CppDumper hizasi; C# assembly yazici)
      - **TAMAMLANDI** (bkz. 1.22: gercek ECMA-335 yazici AsmWriter - PE32+CLI+
      BSJB+metadata tablolari; dnSpy/ILSpy ile acilir; enum sabitleri
      Constant tablosunda; bagimsiz Python dogrulayici 248/248 PASS).
      v2 kapsam (0.6.5) TAMAMLANDI: generic imzalar (GENERICINST/VAR/MVAR/
      ARRAY), InterfaceImpl, GenericParam (tip+metod), Property/Event/
      MethodSemantics tablolari (FNPTR fallback + property sig param'lari
      belgeli kisaltma olarak kald; MethodSpec - generic metod cagrilari -
      yazilmaz, bkz. 1.22 sinirlar).
- [x] GWorld/GEngine/GInstance icin patternsleuth-tipi sekil dogrulayicilar
      (REFERENCES 12.3) - **TAMAMLANDI** (bkz. 1.19: ShapeSpec + oy tabanli
      kabul, super/outer/slot-window dogrulayicilari, sentez fixture e2e)
- [x] CDO (ClassDefaultObject) deger cikarimi -> SDK'ya varsayilan degerler
      (REFERENCES 12.4) - **TAMAMLANDI** (bkz. 1.20: CdoScraper modulu,
      defaults.txt/json sidecar + SDK header yorumlari, sentez fixture 53/53
      PASS, main.cpp e2e)
- [x] ELF canli destek: Android emulatore GDB/ptrace benzeri okuma katmani
      - **TAMAMLANDI** (bkz. 1.23: RspReader GDB RSP istemcisi --rsp;
      arastirma/plani RESEARCH.md bolum 2, sentez fixture 32/32 PASS,
      --hex --rsp canli akisi e2e dogrulandi)
- [x] Blueprint yuzey taramasi (UBlueprintGeneratedClass fonksiyon bayraklari)
      (REFERENCES 12.5) - **TAMAMLANDI** (bkz. 1.21: shallow pass flag + isim
      duzeyi; bytecode/graf hala uzun vade arastirmasi)
- [x] UE surum tablosunu 5.4+ icin genisletmek (yalnizca veri ekleme)
      - **TAMAMLANDI** (bkz. 1.4: Builtins tablosunda UE5.4/5.5/5.6 satirlari,
      README surum araliklari 5.0-5.6'ya guncellendi; UE5.4+ satirlari UE5.3
      modelini paylasir, probe + games.ini override ile dogrulanir)

### 2.3 Uzun vade
- [x] Kapali FName havuzlari icin sifir cozme/anahtardan cozme arastirmasi
      (plan: RESEARCH.md bolum 3) - **TAMAMLANDI** (bkz. 1.25: XOR-32
      kurtarma - "None" anchor'dan tam anahtar + printable-oracle dogrulama;
      kurtarilamaz RSA/rolling-tarzi sifrelemeler icin "sifreli havuz" tespit
      sinyali + isim cikisi 0; sentez fixture 19/19 PASS)
- [x] Surucu imzali yukleme paketi (kernel modulu icin sertifikali akis)
      (plan: RESEARCH.md bolum 4) - **TAMAMLANDI** (bkz. 1.26: sign.ps1 +
      make-cab.ps1 (Dev Center attestation) + install-driver.ps1; HVCI/
      Secure Boot hedeflerde test-signing yetersizligi README+KERNEL notu;
      script dogrulamasi kullanici Windows makinesinde)
- [x] Paket (.pak/utoc/ucas) icerik listeleme (FModel hizasi; asset acma
      kapsam disi kalir) - **TAMAMLANDI** (bkz. 1.24: PakLister modulu -
      .pak footer/index taramasi + v10/v11 primary + directory index +
      encoded/non-encoded FPakEntry; .utoc IoStore Zen TOC + directory index
      agaci; sifreli index AES-ECB cozumu (--pakey/games.ini) + "sifreli
      index" etiketi; sentez fixture 62/62 PASS)

### 2.4 Oneri havuzu - yeni temel yetenek arastirmasi (0.6.6, KULLANICI ISTEIGI)

Kullanici istegi: "yeni temel yeteneklerler icin arastirma yap mevcutlari
gelistirme yenilerini ekleme icin oneriler kullanicli sun". Arastirma yontemi:
mevcut modul envanteri (CAPABILITIES 1.1-1.29) x hedef-platform ihtiyaclari
x benzer arac kiyaslari (Il2CppDumper, FModel, patternsleuth, Ghidra headless).

**A - Mevcutlari gelistirme (dusuk risk, yuksek kazanim; once bunlar):**

| # | Oneri | Bagli modul | Neden/etki | Durum |
|---|---|---|---|---|
| A-1 | `process_vm_readv` toplu (iovec) okuma ile ModuleImage snapshot hizlandirma | MemoryReader/LinuxProc | snapshot süresi dusus; B-1 (CROSSPLATFORM 5.3) | **TAMAMLANDI 0.6.8** (bkz. 1.32-A1) |
| A-2 | ELF dump hatti: `--process` Linux'ta ELF ana modul snapshot -> UE4SO tarzi cikti | UniFormat + FileReader | Linux hedefte tam dumper akisi (B-2) | **TAMAMLANDI 0.6.8** (bkz. 1.32-A2) |
| A-3 | `--graph` icin PE32 (x86) destegi: PEFile x86 parse + decoder-free E8 sayac | graph/PEFile | eski 32-bit oyun exe'leri kapsam | **TAMAMLANDI 0.6.9** (bkz. 1.33) |
| A-4 | Cagri grafigine xref tablosu: string->fonksiyon ve api->fonksiyon ters indeks + `--graph-xref <sorgu>` | graph | **TAMAMLANDI 0.6.7** (bkz. 1.30) |
| A-5 | --serve'ye graf sayfasi: callgraph.json'dan gomulu SVG (HexTool deseni) | HttpServer | **TAMAMLANDI 0.7.0** (GET /graph: gomulu JSON+vanilla JS SVG, arama/tooltip; + /dashboard + /out rotalari) |
| A-6 | DEX cagri grafigi: invoke-kind komutlari (0x6e..0x72) + method_ids cozumu | UniFormat/OatVdex | **TAMAMLANDI 0.7.0** (BuildDex: class_defs->class_data->code_item yuruyusu, 35c/45c; sentetik DEX ile dogrulandi) |
| A-7 | UFunction cagri grafigi: functions.json'a callees (RF_Function markali) | ResultExport | **TAMAMLANDI 0.7.0** (native govde E8 rel32 callees kayit duzeyi + BP EX_* sinif duzeyi BpCallsRec; games.ini class.scriptoff opt-in) |
| A-8 | il2cpp metod yerel adresi -> graph dugum adlari (CodeRegistration metod pointerlari ile sub_XXX adlandirma) | graph + Il2CppBinary | **TAMAMLANDI 0.7.0** (--metadata ile: BuildVaNameMap VA->"Ns.Class:Method"; yalnizca sub_/loc_/bos adlar degisir) |

**B - Yeni temel yetenekler (araştirildi, siraya alindi):**

| # | Oneri | Kaynak/karar | Oncelik |
|---|---|---|---|
| B-1 | macOS `mach_vm_read` okuma katmani (IMemoryReader) | CROSSPLATFORM.md 4/B-3; kullanici macOS'ta dogrulayacak | orta | **TAMAMLANDI 0.7.6** (bkz. 1.40: MachReader `#elif __APPLE__` dali; task_for_pid + mach_vm_read_overwrite + PROC_PIDREGIONPATHINFO modul yuruyusu; kullanici macOS makinesinde dogrulama beklenir) |
| B-2 | pidfd tabanli PID-reuse guvenli reader | CROSSPLATFORM.md 2.1 | orta | **TAMAMLANDI 0.7.6** (bkz. 1.40: pidfd pin + re-verify fabrika + poll(POLLHUP) IsOK; proclinux harness 57/57) |
| B-3 | eBPF/kprobes salt-okunur telemetri (kernel 5.x+ arac gerektirir) | CROSSPLATFORM.md 2.1; kapsam buyuk - ozel proje | dusuk | **TAMAMLANDI 0.7.7** (bkz. 1.42: telemetry modulu 0.1.0 — tracefs kprobe_events + elle-assemble eBPF sayac programi, libbpf yok; --kprobe CLI + auto bozulma zinciri; harness 59/59; ayrıcalikli yol kullanici makinesinde dogrulanacak) |
| B-4 | CFG (temel blok grafigi) --cfg: fonksiyon icinde jcc hedef keşfi | graph uzantisi; decoder-free jcc (0F 8x/7x rel) taramasi | **TAMAMLANDI 0.7.0** (cfg.json + dongu ozeti; decoder-free uzunluk cozucu; graph_test.dll ile dogrulandi) |
| B-5 | String xref modulu: tum .rdata dizelerinin referans edildigi fonksiyonlar (ters indeks JSON) | graph verisi uzerine ucuz katman | **TAMAMLANDI 0.6.7** (bkz. 1.30) |
| B-6 | Anti-cheat/packer raporu genisletme: import tablosundan bilinen AC DLL imza listesi + entropy paket ipuclarini rapor sekmesine | StaticAnalyzer uzantisi | **TAMAMLANDI 0.6.7** (bkz. 1.31) |
| B-7 | Savegame sema cikarimi v2: farkli oyun kayitlarindan alan-kaydirma korelasyonu (binfold GUID'leri save chunk'larina) | BinFold + savegame | dusuk | **TAMAMLANDI 0.7.6** (bkz. 1.41: savecorrelate.ts + API + Save Editor "Korelasyon" karti; rsync semantigi kaymaya-dayanikli; verify 37/37) |
| B-8 | UE .umap/.uasset prop tablosu (FModel derinligi) - name table + property serilestirme sablonlari | UniFormat uzerine | **TAMAMLANDI 0.7.0-web** (src/lib/analysis/ueasset.ts: import/export tablolari + property agaci + JSON; C++ UniFormat tarafindan bagimsiz) |
| B-9 | GNames cikarma + veri tipi denetimi adimlarinin 2.2 kapsamina genisletilmesi | types + dump + ue | **TAMAMLANDI 0.7.7** (bkz. 1.43: dump/TypeAudit - tip/boyut cozulebilirlik + ofset cakisma + bosluk + hizalama denetimi, --type-audit CLI + type_audit.json; GNames saglik metrikleri count/printable/unique/None-anchor; pool/legacy parsing + XOR-32 oraklari zaten vardi, tekrar yazilmadi) |

**C - Kullanici istegiyle yapilacaklar listesine alindi:**

- [x] **Basit hizli performans GUI versiyonu** (kullanici notu: "programimizin
      basit hizli performans gui veriyonu"). ONERILEN ILK ADIM islendi:
      --serve gomulu sayfalari (sifir bagimlilik, mevcut HttpServer uzerinden)
      - **TAMAMLANDI 0.7.0** (A-5: GET /graph gomulu SVG cagri grafigi +
      /dashboard + /out rotalari; bkz. 1.34-A5). Kalan secenekler uzun vade:
      (b) TUI (terminal tabanli, ncurses benzeri) - en hizli dusuk-bellek;
      (c) yerel Win32/qt penceresi - en agir. Performans ilkeleri: lazy
      yukleme, index'li arama, ciktilari diskten yeniden okumadan onbellek,
      ilk acilista < 2 sn.

**D - Kullanici istegi: 6 depo entegrasyon arastirmasi (0.7.0; detay:
   docs/INTEGRATION-RESEARCH.md):**

| # | Depo | Lisans | Plan | Durum |
|---|---|---|---|---|
| D-1 | AssetRipper.TextureDecoder | MIT | TS doku cozucu (BC1/BC2/BC3/BC4/BC5/**BC7/BC6H** + ETC1/ETC2 + **ASTC LDR**) + DDS/KTX/KTX2/PVR/ASTC tani + PNG encoder + UI "Doku" sekmesi (kanal izolasyonu) | **TAMAMLANDI 0.7.0 + 0.7.1 faz 2** (bkz. 1.35: BC7/BC6H bcdec-referans 905/905 vektor; ASTC Arm-referans 64/64 blok; HDR CEM gri kepenk) |
| D-2 | zydis | MIT | faz 1: TS disasm VEX uzantisi; faz 2: C++ vendoring + `--asm` | **TAMAMLANDI 0.7.0 faz 1 + 0.7.2 faz 2** (bkz. 1.34 + 1.36: Zydis v4.1.1 vendoring, `--asm`/`--asm-json`, blob dogrulamasi) |
| D-3 | UAssetAPI | MIT | TS UE asset derin okuyucu: Import/Export tablolari (empirik giris boyutu) + property agaci (Int/Float/Str/Name/Bool/Enum/Object/Struct/Array/Set/Map/Delegate) + JSON (B-8 web karsiligi) | **TAMAMLANDI 0.7.0 + 0.7.2 faz 2/3 + 0.7.3 faz 4** (bkz. 1.36: Kismet bytecode okuyucu + .usmap sema okuyucu; bkz. 1.37: unversioned property yuruyusu - FUnversionedHeader fragment/zero-maske + schema-driven deger akisi + ozel struct formatlari + super sema zinciri + kardes usmap eslestirme UI rozetleri; 30 PASS fixture) |
| D-4 | FModel/Snooper (CUE4Parse) | GPL-3 (kod YOK) | pak directory index + AES index cozumleme + utoc dizin indexi + WebGL mesh onizleme | **TAMAMLANDI 0.7.0 faz 1+2 + 0.7.1 faz 4 + 0.7.4 faz 3 + 0.7.5 faz 3b** (bkz. 1.35: .utoc 21-B girdi duzeltmesi + dizin indexi paket adlari + chunk census + UI paneli; bkz. 1.38: StaticMesh render data + GLB/OBJ + three.js WebGL goruntuleyici; bkz. 1.39: SkeletalMesh tam serilestirme - ref-skeleton + skin weights (3 duzen) + BoneMap joint cozumu + GLB skin/IBM + iskelet ustu cizim; 41 PASS fixture) - **ACIK MADDE KALMADI** |
| D-5 | EpicManifestParser | MIT | Epic .manifest (legacy+modern magic) + .item/cloudappmanifest JSON + BuildManifest.xml + Steam .acf (vdf.ts) + depot manifest (yuzeyel) + GOG galaxy JSON + UI "Magaza" sekmesi | **TAMAMLANDI 0.7.0** |
| D-6 | Ben.Demystifier | Apache-2.0 | .NET stack demystify (async/iterator/lambda/localfunc/generics) + Unity player.log / crash log gosterici + UI "Cokme" sekmesi | **TAMAMLANDI 0.7.0** (faz 2 hata-mesaj-zinciri dahil: demystifyAnalysisError + rapor uyarilari; bkz. 1.34) |

### 2.5 Onay bekleyen arastirma notlari

- Ilk not ("GNames cikarma + veri tipi denetimi adimlarinin 2.2 kapsamina
  genisletilmesi") -> B-9 olarak TAMAMLANDI 0.7.7 (bkz. 1.43).
- `LEECH.md` icindeki vmm.dll + `LcReadScatter` notu resmi yol haritasi
  satiri DEGILDIR - oneri havuzuna (A-1) tasindi.

---

## 3. Yasal / kullanim notlari (onemli notlar - tekrar)

- Yalnizca offline analiz, tek oyunculu modding, interop ve motor arastirmasi.
- Cok oyunculu oyunlarda hile amacli kullanim kapsam disidir; anti-cheat
  tespiti hesaba katilmistir (raporda bilgi amacli gosterilir).
- Kernel modu yalnizca sahibi oldugunuz makinede, sizin derlediginiz surucu ile.
- Tum ciktilar ("dump") yalnizca sahibi olunan/yetkili yazilim icin uygulanir.
