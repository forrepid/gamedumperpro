# DumperPro - Arastirma notlari (roadmap acik maddeleri)

Bu dokuman, YAPILACAKLAR listesinde kalan maddelerin "ara-bul-incele" asamasini
belgeler; her bolum uygulama plani + dogrulama stratejisi icerir. Tarih: 2026-11-22.

## 1. Dummy DLL uretimi (Il2CppDumper hizasi; C# assembly yazici)

**DURUM: UYGULANDI (0.6.0 - bkz. CAPABILITIES 1.22).** Asagidaki 3 asamali
plan birebir uygulandi; gercek PE32+CLI+metadata yazimi `src/il2cpp/AsmWriter.*`
icinde, Il2CppType tablosu flatten cozumu `Il2CppBinaryMatch::ResolveTypeTable`,
enum sabit kaynaklari `Il2Metadata::fieldDefaults`. Dogrulama: bagimsiz Python
okuyucu (tests/asmwriter_verify.py) 178/178 PASS.

**v2 kapsami UYGULANDI (0.6.5):**
- GENERICINST/VAR/MVAR/ARRAY imzalari COZULUYOR (GENERICINST: acik tip
  TypeDefOrRef + GENRICINST + args; VAR/MVAR ordinali genericParameters[idx].num
  - il2cpp VAR data tablo INDEXIDIR, ordinal degil; ARRAY: rank + sizes +
  lobounds). FNPTR fallback olarak kald (il2cpp fnptr data semasi
  belgelenmemis; sessiz yanlis imza yerine Object).
- InterfaceImpl tablosu (interfaces TypeIndex[] -> DefOrRef coded).
- GenericParam tablosu: tip + metod seviyesi (container sahibi post-pass
  eslesmesiyle; Owner'a gore sirali).
- Property/Event tablolari + MethodSemantics (Getter/Setter/AddOn/RemoveOn/
  Fire; property sig getter donus tipi - il2cpp property def param tasimaz).
- Dogrulama: 248/248 PASS (v2 imza bayt kontrolleri + yeni tablo satir
  icerikleri); Regresyonlar: sig_shape 2/2, cdo/bp/fn harness, rsp fixture,
  pak fixture 62/62, AXML e2e temiz.

**Kalan (belgeli kisaltmalar + kullanici dogrulamasi):**
- FNPTR imzalari (Object fallback)
- Property sig param tipleri / indexed property param'lari
- MethodSpec tablosu (generic metod CAGRILARI; tanimlar GenericParam ile
  yazilir; binary methodSpecs taramasi script.json icin mevcut)
- Kullanici dogrulamasi: Windows'ta dnSpy/ILSpy acilisi + gercek oyun
  metadata'larinda round-trip kontrolu

**Orijinal plan (uygulanirken referans):**
1. Metadata tablolari (alt kume): Module(0x00), TypeRef(0x01), TypeDef(0x02),
   Field(0x04), MethodDef(0x06), Param(0x08), TypeSpec? (generic'ler v1'de
   atlanir), CustomAttribute(0x0C) - Il2CppType -> TypeRef/TypeDef esleme;
   #Strings/#Blob/#US heap + #~ tablo akisi (heap-size flag, sorted-tablo maskesi)
2. PE/CLI: .text bolumunde CLI header (0x48) + metadata root (BSJB) + entrypoint
   stub; method RVA'lari dummy `ret` thunk'larina veya 0 (native eslestirme
   varsa gercek RVA notu CustomAttribute olarak yazilir)
3. Dogrulama: sentez metadata fixture'i (cdo_fixture tarzi) -> uretilen DLL'i
   `System.Reflection.Metadata` ile .NET'ten (dotnet script varsa) veya
   dnSpy/ILSpy acilisiyla dogrulama; peverify yerine ILDASM round-trip

**Risk/eter:** tablo satir indeksleme + heap offset pad kurallari (ECMA-335 II.24)
hataya acik; v1 kapsam: sinif/alan/metod imzalari + enum sabit degerleri
(Constant tablosu 0x0B). Generic tipler ve interface implements v2'ye birakilir.

## 2. ELF canli destek (Android emulator okuma katmani)

**DURUM: UYGULANDI (0.6.1 - bkz. CAPABILITIES 1.23).** Asagidaki onerilen yol
birebir uygulandi: `src/core/RspReader.*` GDB RSP istemcisi, `--rsp host:port`
CLI bayragi, `--hex --rsp` canli hex hatti. Dogrulama: sentez RSP sunucusu
tests/rsp_fixture.py + rsp_harness.cpp 32/32 PASS. Sinirlar: UE SDK uretimi
ELF modulde kapsam disi (PE-based ModuleImage; ELF statik hatta girer),
calisirken okuma stub'a gore E/timeout donebilir (sessiz yanlis veri yok).

**Iki gecerli yol:**
- (a) QEMU/Android emulator gdbstub (RSP protokolu): emulator `-qemu -gdb tcp::5554`
  veya `adb jdwp` degil, emulatorun `gdbserver` portuna RSP istemci baglantisi;
  `g`/`G`, `m addr,len` paketleri guest fiziksel/sanal bellek okur. Arti: root
  gerektirmez, emulatore ozel; eksi: ptrace dosyali okumadan yavas, cihaz
  baglantisi yonetimi (qemu monitor ile program baslatma) gerekir.
- (b) Host tarafinda ptrace + `process_vm_readv`: emulator QEMU surecine baglanip
  guest RAM yedegini okumak mumkun DEGIL (guest fiziksel bellek QEMU user
  adres uzayinda ama haritasi surum-bagli ve yapilandirilmis; LdxRaw benzeri
  reverse-engineering gerekir - kapali FName havuzu disi, kapsam genisler).

**Onerilen:** (a) RSP istemci modulu `src/core/RspReader.*` - `IMemoryReader`
arayuzunu uygular (Read/ReadPtr/ReadI32/ReadScatter); HexTool/OpenLive hattina
dogal oturur. Dogrulama: emulator yerine gtest tarzi degil, gercek qemu `-gdb`
ile sentez ELF (testlib.so tarzi) uzerinden okuma e2e; Linux host'ta yapilabilir.

## 3. Kapali FName havuzlari (sifir cozme/anahtar arastirmasi)

**DURUM: UYGULANDI (0.6.3 - bkz. CAPABILITIES 1.25).** Asagidaki planin
(1) maddesi birebir uygulandi: XOR-32 "veri baytlari" sifreleme modelinde
"None" anchor'dan (veri ofsetleri 2..5 -> anahtar bayt pos 2,3,0,1) tam
anahtar kurtarma + printable-oracle/giris-yuruyusu dogrulama
(src/ue/NameArray.cpp TryRecoverXor32). (3) maddesi: kurtarilamaz
RSA/rolling-tarzi sifrelemelerde "sifreli havuz" tespit sinyali (blok0
makul + header makul + printable-oran < %50) + isim cikisi 0 (sessiz bozuk
isim YOK). (2) maddesi (il2cpp literal havuzu capraz-anahtar) kapsamda
degerlendirilmedi - XOR-32 tek-anhtar modeli dogrudan kurtarma yeterli
kanit sagladi; kalan sinirlar: cok-blok/anahtar-rotasyonu varyantlari ve
RSA-tarzi sifrelemeler kurtarilamaz (tespit + etiket). Dogrulama:
tests/fn_fixture.py + tests/fn_harness.cpp 19/19 PASS.

**Sinyal:** printable-ratio testi zaten var (NameArray). Ek sinyaller: havuz
blocs'larinda u16 UTF-16 agirlikli veri ama ASCII disi dagilim; XOR anahtarli
girdilerde ayni blok icinde tekrar eden bayt-maskeleri.
**Yontem:** (1) anahtar-aday arama: girdi header'indaki (bIsWide+Len) bilinen
bit duzeni korunur genelde - Len alanini degil veri baytlarini XOR'layan
suzumlerde 32-bit anahtar adaylarini printable-oracle ile filterele;
(2) prozelli-anahtar: il2cpp string literal havuzu ile FName havuzu arasinda
ortak anahtar kullanimi test et; (3) basarisizlikta rapora "sifreli havuz"
etiketi + cikis 0 (sessiz bozuk isim uretme YOK).
**Kapsam:** arastirma + tespit iyilestirmesi; garanti cozum yok (ozel sularda
RSA-anahtarli sifreleme bilen build'ler var).

## 4. Surucu imzali yukleme paketi (kernel modulu)

**DURUM: UYGULANDI (0.6.4 - bkz. CAPABILITIES 1.26).** Asagidaki plan
birebir uygulandi: windows/sign.ps1 (TestCert/Sign/Verify - signtool /fd
sha256 /tr TSA /ds), windows/make-cab.ps1 (Dev Center attestation cab
paketleme), windows/install-driver.ps1 (certutil/pnputil/sc akisi + test
ve attestation modlari). HVCI/acik Sistem butunlugu hedeflerde attestation
imzasi zorunlu - test-signing yeterli olmadigini README (windows/README.md
bolum 6) ve KERNEL.md bolum 5 notu tasiyor. Script dogrulamasi sandbox'ta
PowerShell/WDK yok (kullanici Windows makinesinde; akis README bolum 6'da).

**Gercek akis:** EV/ova kod imzalama sertifikasi + (Windows 10/11 1607+)
Microsoft Hardware Dev Center "attestation signing" (HLK testi gerektirmeyen
hizli akis) -> .cat + imzali .sys; yukleme: `sc create` / `pnputil`. DumperPro
kernel modulu zaten test-signing modunda calisiyor (docs/KERNEL.md).
**Plan:** build kit'e `sign.ps1` (signtool /fd sha256 /tr TSA /ds) + dev center
cab paketleme betigi; HVCI/acik Sistem bütünlugu hedeflerde attestation
imzasi zorunlu - test-signing yeterli olmadigini README'ye not ekle.

## 5. Paket (.pak/utoc/ucas) icerik listeleme (FModel hizasi)

**DURUM: UYGULANDI (0.6.2 - bkz. CAPABILITIES 1.24).** Asagidaki plan
birebir uygulandi: `src/file/PakLister.*` modulu (AES-128 core dahil),
UniFormat::SniffMagic'e "pak"/"utoc" turlari, StaticAnalyzer iki yeni kind
dali, `--pakey` CLI + games.ini `pakey` anahtari, `<stem>_packages.txt/json`
ciktilari. Dogrulama: sentez uretici tests/pak_fixture.py + CLI e2e 62/62
PASS (FIPS-197 C.1 + openssl AES karsilastirmalari dahil). Sinirlar: asset
acma/cozme kapsam disi; utoc AES_CTR directory index CTR ile cozulur (IV12 +
BE32 sayac), ECB paklerde sifreli index anahtar yoksa "sifreli index"
etiketi ile raporlanir (sessiz bozuk cikti yok). Kaynak dogrulamasi: CUE4Parse
(FPakInfo/FPakEntry/PakFileReader/FIoStoreTocHeader/FIoStoreTocResource/
IoStoreReader) - RESEARCH'teki eski utoc magic tahmini ('TOCZ') kaynaklardan
"-==--==--====-" (0x2D 0x3D ...) olarak DUZELTILDI.

**Kapsam:** YALNIZCA liste (asset acma/cozme disi - FModel/kapsam disi degil).
- .pak: EOF'ta footer (magic 0x5A6F12E1, v8/v9/v11), index ofseti + sifreli
  index desteği (anahtar games.ini'den); path-hash index yeterli (tam index
  sifreliyse liste yazilamaz - "sifreli index" etiketi)
- .utoc/.ucas (IoStore Zen): TOC header magic 'ZENTOC'? (0x5A6F4354 'TOCZ'
  little-endian), paket id tablosu + entry metadata; sifreli TOC anahtar
  games.ini'den
- Cikti: `<game>_packages.txt` (pak/utoc kayit sayisi, ilk N yol) + JSON;
  StaticAnalyzer'a 4. format olarak baglanir (magic sniffing)
**Dogrulama:** python sentez .pak/utoc uretici (fixture kalibi) + gercek
oyun paketi (varsa) uzerinden yol listesi eslesmesi.

---

## 6. Cagri grafigi + program akis izi (0.6.6, kullanici istegi)

Iki modul tek tasarim karari setiyle geldi (uygulama: src/graph/CallGraph.*,
CAPABILITIES 1.27/1.28):

1. **Fonksiyon keşfi katmanlari** (duyarlilik -> dogruluk sirasi):
   PE x64 .pdata > ELF dynsym STT_FUNC > E8 rel32 hedef taramasi (binfold
   sweep.rs muadili). Keşif katmani `format` etiketinde raporlanir.
2. **Kenar taramasi decoder-free**: E8 (call), E9 (tail-call), FF 15/FF 25
   (IAT slot), lea/mov reg,[rip+d32] (dize referansi). Disassembler
   CATMAYIyoruz (Capstone bagimliligi projenin sifir-bagimlilik ilkesine
   uymaz); yanlis-eslesme riski "tahmini" etiketiyle kabul edildi.
3. **Adres uzayi**: PE -> VA = ImageBase+RVA; ELF -> vaddr; kenarlarin
   `site` alani cagri komutunun VA'si (adresli baglilik gostermi istegi).
4. **IAT slot esleme**: PEFile::Imports'a `iatRvas` paralel dizisi eklendi
   (OriginalFirstThunk isim cozumu + FirstThunk slot adresi birlikte).
5. **Boyut-0 dugum siniri**: entry/unknown dugumler dosyanin kalanini
   taramasin diye sonraki fonksiyon baslangicine keklenir (binfold sweep
   ayni yaklasim).
6. **Akis izi siralama**: DFS pre-order (cagiran cagilandan once), cocuklar
   cagri site adresi sirali; fazlar TLS/init_array -> entry -> calisma ->
   exit/fini_array. Kullanici istegindeki "kapanmasina dogru siralanmis akis"
   bu faz siralamasiyla karsilanir.
7. **Cikti semalari**: "dumperpro-callgraph" / "dumperpro-flowtrace" (v1) -
   web platformu (src/lib/analysis/callgraph.ts) ayni semayi uretir, UI
   tek sekmede SVG graf + akis listesi gosterir.

## 7. Windows-disi sistem API arastirmasi (0.6.6, kullanici istegi)

Tam arastirma docs/CROSSPLATFORM.md'de; burada karar ozeti:

- **Linux** `/proc/<pid>/mem` (pread/pwrite) + `/proc/pid/maps`: EKLENDI
  (ProcLinuxReader, harness 21/21). `process_vm_readv` batch oneri (A-1).
- **Android**: GDB RSP (0.6.1) birincil yol olarak korundu; SELinux
  kisitlari nedeniyle cihaz-uzeri ptrace kapsamdisi. QEMU user-mode
  `-gdb` hatti dokumante.
- **macOS**: mach_vm_read + task_for_pid (entitlement) B-1/B-3 onerisi;
  bu donemde kod yok, offline MachO analizi zaten var.
- **Reddedilenler**: /dev/mem (STRICT_DEVMEM), userfaultfd, libmemunreachable,
  iOS JB yollari - gerekceleri CROSSPLATFORM.md tablolarinda.

---

## 8. GNames + tip denetimi (B-9, 0.7.7)

Oneri havuzu notu: "GNames cikarma + veri tipi denetimi adimlarinin 2.2
kapsamina genisletilmesi" (CAPABILITIES 2.5'teki ilk onay-bekleyen madde;
kullanici acik madde kapatma talimatiyla onaylandi). Uygulama: CAPABILITIES
1.43 + `src/dump/TypeAudit.h/.cpp` + `--type-audit`. Burada arastirma kararlari:

1. **Kapsam arastirmasi kuculdu (dürüst kayit):** notun ilk yarisi zaten
   yapilmisti - FNamePool (UE4.23+) + legacy TNameEntryArray parsing,
   "None" anchor giris dogrulamasi, printable-oracle ve XOR-32 anahtar
   kurtarmasi RESEARCH 3 / CAPABILITIES 1.25 kapsaminda vardi; SigFinder'da
   5 FNamePool aday imzasi hazirdi. Tekrar YAZILMADI; yerine iki gercek
   acik kapatildi.
2. **GNames saglik metrikleri:** parse-anindaki oraklar (None anchor,
   printable-oracle) cikti kumesi uzerinden serbest dogrulamaya acildi:
   `ComputeNameHealth` (count / printable% / unique% / None-anchor) saf
   fonksiyon, her UE dump akisinda "Names parsed" sonrasi tek satir
   ozet verir. Not: unique% oncesi hicbir yerde hesaplanmiyordu; isim
   havuzu kopya tekrarlarinin (orn. duplicate chunk okuma) tespitine
   ilk kereliğine olanak saglar.
3. **SDK tip denetimi (gercek acik):** dump ciktilarinda duzen denetimi
   yoktu - SDKGenerator bosluklari dolduruyor (`uint8 UnknownData_...`)
   ama cakisma, hizalama, cozulemeyen tip raporlamiyor. Kararlar:
   - Boyut kaynaklari sirali: (1) bellekten okunan `ElementSize * ArrayDim`
     (gercek deger), (2) kanonik UE tablosu yalnizca surumler arasi sabit
     yerlesimler icin (NameProperty=8 [FName i32+i32; 4.23+ havuz yapisi
     dahil], UObject*/UClass* = 8, skalerler 1/2/4/8). FString/FText/
     container/struct boyutlari HICBIR kosulda tahmin edilmez - "unknown"
     listelenir (sessiz tahmin yok ilkesi; FVector 12/24 float/double
     yapilarina binaen struct boyutu era-bagimli oldugundan tabloya ALINMADI).
   - Bitfield bool paketleme: ayni ofset bitfield-bool kumesi tek 1-bayt
     span (SDKGenerator::EmitMembers bit kuraliyla ayni esik:
     fieldMask!=0 && !=0xFF); farkli span cakismalari mismatch.
   - Hizalama: skalerlerde dogal hizalama (cap 8), bitfield haric;
     yapilandirilmis tiplerde evrensel 4-bayt taban - 16B float yapilari
     (FQuat) 4-hizali oldugundan pow2-floor yanlis pozatif uretmez.
   - Yapisi: denetim cekirdegi SAF std include (harness tek dosya linkler);
     UEContext toplamasi main.cpp'te glue; cikti BuildText (binfold rapor
     deseni) + BuildJson (dumperpro-type-audit v1).
4. **Sonuc:** 2.5'teki ilk onay notu KAPANDI (B-9 -> TAMAMLANDI 0.7.7);
   2.2 orta vade kapsamindaki "veri tipi denetimi" istegi types modulunun
   0.5.2 aciklamasina islenmistir.

---
Bu dokuman yol haritasi maddeleriyle eslestirilir: 1 -> Dummy DLL, 2 -> ELF canli,
3 -> FName sifreleme arastirmasi, 4 -> surucu imzalama, 5 -> pak listeleme,
6 -> cagri grafigi + akis izi, 7 -> platform API (CROSSPLATFORM.md),
8 -> GNames + tip denetimi (CAPABILITIES 1.43, B-9).

