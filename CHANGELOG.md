# Değişiklik Günlüğü


## [0.7.7] — 2026-12-09

### Eklendi — C++ motoru (DumperPro)

- **B-3: kprobe/eBPF salt-okunur telemetri modülü `telemetry` 0.1.0** (öneri
  havuzu B-3 / CROSSPLATFORM 2.1; CAPABILITIES 1.42; araştırma + tasarım:
  `DumperPro/docs/TELEMETRY.md`):
  - Sıfır bağımlılık: `linux/bpf.h` / `linux/perf_event.h` / libbpf **yok** —
    minimal UAPI alt kümesi `Telemetry.h` içinde static_assert'li (bpf_cmd,
    map/prog type, helper id'ler, `bpf_insn` 8 B, `bpf_attr` LP64 alt kümesi
    20/32/48 B, `perf_event_attr` VER0 64 B; x86-64 `SYS_bpf=321` /
    `SYS_perf_event_open=298` fallback'li)
  - **eBPF backend**: `BPF_MAP_TYPE_ARRAY` harita + elle-assemble
    `BPF_PROG_TYPE_KPROBE` **sayaç** programı (map_lookup_elem → BPF_XADD,
    miss yolunda map_update_elem; ~22 insn; opkod aritmetiği
    0xB7/0xBF/0x07/0x0F/0x15/0x05/0x95/0x85/0x7B/0x62/0xC3/0x79/0x18
    compile-time kanıtlı) + `BPF_PROG_LOAD` (license "GPL",
    kern_version=uname) + hata durumunda verifier-log'lu açıklama
  - **Attach (libbpf'siz resmi yol)**: tracefs kprobe event id →
    `perf_event_open(PERF_TYPE_TRACEPOINT)` CPU başına (pid=-1, cpu=N) →
    `ioctl(PERF_EVENT_IOC_SET_BPF)` → ENABLE → pencere → DISABLE → `read()`
    toplamı ↔ BPF sayacı → `dropped_estimate = total - counted`
  - **tracefs backend**: `p:dp_telm_<n> <symbol>` + `enable` + `trace_pipe`
    okuyucu thread (O_NONBLOCK + poll dilimleri) + `ParseTraceLines` toplama
    + `-:<name>` kalıcı temizleme (silinemezse uyarı + manuel komut)
  - **Auto bozulma zinciri**: bpf() capability probe → eBPF dene →
    başarısızsa tracefs → ikisi de yoksa birleşik açıklamalı hata
    (CAP_BPF / tracefs root / container sandbox); `--kprobe-mode bpf|tracefs`
    ile zincir atlama
  - Kapsam: yalnız SAYAÇ telemetri — program ctx dereference/argüman okuma
    yapmaz (verifier-safe), salt-okunur, **anti-cheat bypass değildir**;
    kallsyms sembol doğrulaması best-effort (kptr_restrict uyarısı)
  - Platform kapılama: modül Windows/macOS'ta da derlenir; Run() non-Linux'ta
    `ok=false` + "telemetry requires Linux" (ProcessReader gating deseni)
- **CLI** (`--kprobe` bağımsız mod; binfold/asm deseni): `--kprobe <spec>`
  (tekrarlanır; sembol veya `symbol+0xNN`), `--kprobe-mode
  <auto|bpf|tracefs>`, `--kprobe-ms <n>` (1..60000, default 2000),
  `--kprobe-json <file>`; `modes` sayacı + karşılıklı dışlama hata
  metinleri güncellendi; `--help` örnek + bayrak satırları
- **Registry**: `telemetry 0.1.0` satırı (`--modules` tablosu)
- **B-9: GNames sağlık metrikleri + SDK tip denetimi** (öneri havuzu B-9 /
  CAPABILITIES 1.43; `src/dump/TypeAudit.h/.cpp`, saf std include):
  - Tip denetimi (`--type-audit`): alan tipi/boyut çözülebilirlik
    (ElementSize·ArrayDim birincil; NameProperty=8, ptr=8, skalerler kanonik
    yedek; FString/FText/container/struct **tahmin edilmez** → "unknown"),
    ofset çakışma tespiti (aynı-ofset bitfield-bool kümesi tek 1-bayt span),
    boşluk sayımı (ara + PropertiesSize kuyruğu), hizalama uyarıları
    (skalerlerde doğal hizalama cap 8, yapılandırılmış tiplerde 4-bayt taban),
    span > PropertiesSize mismatch
  - Çıktı: stdout TYPE AUDIT REPORT (hizalı [STATUS] tablo + summary,
    ilk 64 struct) + `<out>/type_audit.json` (elle serileştirilmiş
    `dumperpro-type-audit` v1 şeması, stabil alan adları) +
    `result.json` artifacts kaydı; `--no-sdk` ile de çalışır
  - `--type-audit` bir mod değil: UE dump hattını (process/pid/file/device)
    güçlendiren bayrak; graph/flow alt-bayrak deseniyle doğrulanır,
    names-only kısmi çıkışta açıkça "skipped" uyarısı verir
  - GNames sağlık metrikleri: `ComputeNameHealth` (count / printable% /
    unique% / None-anchor) — her UE dump akışında "Names parsed" sonrası
    tek satır `GNames health: ...`
  - Registry: `types 0.5.1 → 0.5.2` (+ "SDK type audit (--type-audit)");
    `--modules` satır tamponu 128 → 256 (uzun açıklama truncation'ı)
- **B-9 CLI**: `--type-audit` bayrağı + `--help` örnek satırı

### Doğrulama — C++ motoru
- `tests/telemetry_harness.cpp` **59/59 PASS**: ParseTraceLines (klasik
  ftrace satırı, `common_pid=` alanı, tireli comm, bozuk satır → unparsed,
  pid kümeleri), UAPI sabitlerinin çalışma-zamanı aynası (opkodlar +
  perf ioctl'ler), BuildReport satır/toplam/per-sec, BuildJson alan/escape,
  Run() yetkisiz-konteyner temiz-basarisizlik sözleşmesi (crash/hang yok)
  + boş probe listesi + explicit tracefs/bpf modları
- Tam motor derlemesi temiz (zydis vendor 31 C objesi c11 + C++20 link)
- `tests/typeaudit_harness.cpp` **109/109 PASS** (B-9): boyut çözücü tablosu
  + unknown ilkesi, all-ok/çakışma/boşluk/bitfield-küme/hizalama/kalıtım-
  bölgesi/exceeds/başlangıç-boşluğu örnekleri, AuditAll toplamları,
  NameHealth printable/unique/None örnekleri, BuildText/BuildJson
  substring + JSON escape + 64-struct metin kepeni. Sıfır yeni uyarı
  (TypeAudit/ModuleRegistry/main dahil); regresyon: telemetry 59/59,
  xref 44/44
- Regresyon: `tests/xref_harness.cpp` **44/44 PASS** (değişiklik yok)
- Canlı smoke (sandbox, uid != root, tracefs yok, bpf map create OK):
  `--kprobe __x64_sys_openat --kprobe-ms 300` → "eBPF backend failed ...
  falling back to tracefs" uyarısı + birleşik açıklamalı hata, ~1 sn,
  asla askıda kalmaz. **Ayrıcalıklı yol (root/CAP_BPF, kernel 5.x+)
  kullanıcı makinesinde doğrulanacak** — B-1 macOS örneğindeki gibi dürüst
  not; `dropped_estimate` ve per-CPU sayaç davranışı orada sınanır.

### Belgeler
- `DumperPro/docs/TELEMETRY.md` (YENİ): araştırma + tasarım — iki sıfır-
  bağımlılık yol, elle-assemble program + attach akışı, güvenlik/kapsam,
  yetki matrisi + bozulma zinciri, CLI + JSON şeması + sınırlar, kaynaklar
- `DumperPro/docs/CAPABILITIES.md`: 1.42 girdisi + B-3 satır durumu
- `DumperPro/docs/CROSSPLATFORM.md`: §2.1 kprobes/eBPF satırı EKLENDİ,
  yeni §5.4 telemetri notu
- `docs/modules.md`: modül tablosuna `asm`/`telemetry` satırları + "Telemetry
  Modülü" kullanım bölümü (backend'ler, yetki matrisi, temizleme garantisi)
- `DumperPro/README.md`: 4 `--kprobe` bayrağı + bir kullanım örneği

## [0.7.6] — 2026-12-08

### Eklendi — C++ motoru (DumperPro)

- **B-1: macOS okuma katmanı `MachReader`** (CROSSPLATFORM 5.3 madde 3 /
  öneri havuzu B-1; CAPABILITIES 1.40):
  - `ProcessReader.cpp`'e `#elif defined(__APPLE__)` dalı: `task_for_pid` +
    `mach_vm_read_overwrite` canlı okuma (kısmi-okuma tamamlamalı; unmapped
    → sıfır-doldur + LastError, Linux dalıyla aynı sözleşme)
  - Write = sayfa tabanlı `mach_vm_region(VM_REGION_BASIC_INFO_64)` sorgusu +
    `mach_vm_protect(VM_PROT_WRITE|VM_PROT_COPY)` + sayfa-parçalı
    `mach_vm_write` + best-effort koruma geri koyma (Windows
    VirtualProtectEx onarım deseni)
  - Modules = `proc_pidinfo(PROC_PIDREGIONPATHINFO)` bölge yürüyüşü (Linux
    maps politika kopyası: path'i olan VE en az bir VM_PROT_EXECUTE bölgesi
    = modül; 512 modül / 65536 bölge kepenki); MainModuleBase =
    proc_pidpath eşleşmesi; TargetName = proc_pidpath basename
  - `CreateProcessReader`/`ListLiveProcesses`: `proc_listpids` +
    `proc_pidpath` taraması; GameAssembly/-Shipping/UnrealEditor ipuçları
    Linux dalıyla aynı
  - Yetki gerçekliği: SIP açıkken root + `com.apple.security.cs.debugger`
    entitlement'lı imzalı binary; KERN_FAILURE'da açıklayan LastError.
    Kullanıcı macOS makinesinde doğrulama beklenir (sandbox Linux'tur,
    dal derlenmez)
- **B-2: pidfd tabanlı PID-reuse güvenli attach (Linux)** (CROSSPLATFORM
  5.3 madde 4 / öneri havuzu B-2; CAPABILITIES 1.40):
  - `CreateProcessReader` "çöz → pin → re-verify" düzeni: `pidfd_open`
    (kernel 5.3+, x86-64 SYS=434) tutamacı proses nesnesine kilitler; pid
    tutamacın ömründe geri dönüşümlü değil → name→pid çözümleme ile
    `/proc/<pid>/mem` açılımı arasındaki klasik yarış kapanır
  - pid modu: ESRCH → "has already exited (pidfd_open ESRCH)" açıklayan
    hata; isim modu: pin sonrası cmdline re-verify (4 deneme)
  - `ProcLinuxReader` pidfd'yi fabrikadan sahiplenir; `IsOK()`
    `poll(POLLHUP)` ile — task çıkışı zombie/reap durumundan bağımsız
    bildirilir; belirsiz poll hatasında "yaşıyor" kabulü
  - Eski kernelde ENOSYS → klasik yola düşüş (davranış korunur; Log::Info)
  - Attach logu: "pidfd-pinned attach (PID-reuse safe; kernel 5.3+)"

### Eklendi — Web platformu
- **B-7: Save alan-kaydirma korelasyonu (sema cikarimi v2)** (CAPABILITIES 1.41):
  - `src/lib/analysis/savecorrelate.ts` — iki save arasinda rsync-semantiği
    kaymaya-dayanikli blok korelasyonu: zayif (adler-32, kaydirilabilir) +
    guclu (FNV-1a) cift parmak izi; B tarafi her bayt ofsetinde pencere
    taramasi (icerik N bayt kaymis olsa bile eslesme bulunur); sabit-delta
    zincirleri; tum-bir-bayt dolgu bloklari haritaya alinmaz
  - Bolge siniflari: ayni / kaydirildi (delta = b-a) / degisti / eklendi /
    cikarildi + kayma histogrami (top-8) + benzerlik %
  - `POST /api/uploads/[id]/savecorrelate?otherId=<id>` + Save Editor
    sekmesinde "Alan Kaydirma Korelasyonu" karti (yukleme secici +
    bolge tablosu); girdi capi 32 MB
  - Kullanim: ayni oyunun iki surumu karsilastirilir -> alan ekleyen
    guncellemede hangi bolumlerin kac bayt kaydigi gorulur
- **Doğrulama:** `bun run scripts/verify-savecorrelate.ts` — **37/37 PASS**

### Doğrulama — C++ motoru
- `tests/proclinux_harness.cpp` **57/57 PASS** (48 eski + 9 yeni: pidfd_open
  kernel yeteneği, canli-proses poll sessizliği, isim-cozumleme
  scan→pin→re-verify + fork-kopya cookie okuması, olu-proses inert-reader
  sözleşmesi x3)
- Tam motor derlemesi temiz (zydis vendor 26 C objesi c11 + C++20 link);
  `--modules` tablosu değişmez; canlı smoke test: `--pid <live>` →
  "pidfd-pinned attach" logu

### Belgeler
- `docs/CROSSPLATFORM.md`: §2.1 pidfd satırı EKLENDİ, §4 macOS tablosu +
  karar güncellendi, §5.3 madde 3-4 TAMAMLANDI işlendi
- `docs/CAPABILITIES.md`: 1.40 (B-1+B-2) + 1.41 (B-7) girdileri,
  B-1/B-2/B-7 satır durumları

## [0.7.5] — 2026-12-09

### Eklendi — D-4 faz 3b tamamlandı: SkeletalMesh tam serileştirme (ref-skeleton + skin weights + GLB skin)

**Neden:** 6-depo entegrasyonunun (D-1..D-6) geriye kalan SON açık maddesi:
D-4 faz 3b "SkeletalMesh tam serileştirme (FSkeletalMeshRenderData / chunks /
skin weights — ayrı araştırma turu)". Referans doğrulaması upstream master
kaynak incelemesiyle yapıldı (kod kopyalaması yok, format davranışı referans):

- **FabianFG/CUE4Parse** (FModel'in parse katmanı; /tmp sparse-clone ile
  birebir incelendi): `USkeletalMesh.cs` (post-props sırası: strip bayrakları +
  ImportedBounds (FBoxSphereBounds, LWC farkındalı) + SkeletalMaterials raw dizi
  + FReferenceSkeleton + bCooked + LOD'lar + numInlinedLODs/numNonOptionalLODs +
  dummyObjs + bEnablePerPolyCollision→BodySetup), `FStaticLODModel.cs`
  (SerializeRenderItem yeni format: strip + bIsLODCookedOut/bInlined +
  RequiredBones + Sections + ActiveBoneIndices + buffersSize + inline
  SerializeStreamedData ya da FByteBulkData+SerializeAvailabilityInfo;
  SerializeRenderItem_Legacy < 4.24: sections→indices→bones→buffers→adjacency→
  cloth→profiles; SerializeStreamedData 13 aşama: FMultisizeIndexContainer +
  FPositionVertexBuffer + FStaticMeshVertexBuffer + FSkinWeightVertexBuffer +
  FColorVertexBuffer + adjacency (UE5Release < RemovingTessellation) +
  FSkeletalMeshVertexClothBuffer + FSkinWeightProfilesData + ray tracing
  (4.27+; UE5.6+ offline header) + morph vertex info buffers
  (UE5SpecialProject ≥ 7; tüm UE5) + vertex attribute map (UE5Main ≥ 113; 5.3+)
  + half edge buffer (Fortnite ≥ 134; 5.4+)),
  `FSkelMeshSection.cs` (MaterialIndex i16 + RecomputeTangentCustomVersion
  bool/mask + bCastShadow + bVisibleInRayTracing (UE5Main ≥ 54) +
  BaseVertexIndex + ClothMappingDataLODs (AddClothMappingLODBias 15:
  tek/katmanlı) + BoneMap u16[] + MaxBoneInfluences (UE5Main ≥ 123 packed) +
  FClothingSectionData (FGuid+i32 = 20B) + DupVert blokları (UE4.23
  class-strip(1)) + bDisabled (ReleaseVer ≥ 12)),
  `FSkinWeightVertexBuffer.cs` (3 düzen: < 4.24 bExtra+numVertices / 4.24-4.26
  +Stride / 4.26+ UnlimitedBoneInfluences (AnimVer ≥ 5) bVariable+maxInf+
  numBones+numVertices+16bitBoneIndex+16bitBoneWeight (UE5Main ≥ 90; 5.2+) +
  ham blob bulk + lookup (değişken: offset=Lookup[i]>>8, adet=Lookup[i]&0xFF)),
  `FSkinWeightInfo.cs`, `FMultisizeIndexContainer.cs` (dataSize u8 2/4),
  `FReferenceSkeleton.cs` + `FMeshBoneInfo.cs` (FName+ParentIndex; FTransform
  pozlar FReal=LWC'de double; name->index map 310+), `FSkeletalMaterial.cs`
  (CoreVer SkeletalMaterialEditorDataStripping 4.25+ imported-slot bayrağı),
  `FMeshToMeshVertData.cs` (UE4 64B / UE5 LWC 112B — FVector4 FReal),
  `FSkinWeightProfilesData.cs` + `FRuntimeSkinWeightProfileData.cs` (4.26+
  yeni düzen), `FSkeletalMeshAttributeVertexBuffer.cs`,
  `FSkeletalMeshHalfEdgeBuffer.cs`, `FMorphTargetVertexInfoBuffers.cs`,
  `FSkeletalMeshVertexClothBuffer.cs` + Versions/* (FSkeletalMeshCustomVersion
  GUID D78A4A00 Get() düşüşleri, FAnimObjectVersion, FUE5MainStreamObjectVersion
  düşüşleri, FFortniteMainBranchObjectVersion, FReleaseObjectVersion,
  FRecomputeTangentCustomVersion, FCoreObjectVersion,
  FUE5SpecialProjectStreamObjectVersion) + VersionContainer.cs bool haritası
  ("SkeletalMesh.UseNewCookedFormat" = ≥ 4.24; "SkeletalMesh.HasRayTracingData"
  = ≥ 4.27).
- **Skin joint çözümü:** ham skin-weight bone indeksleri section yerelidir
  (4.13+ CombineSectionWithChunk); CUE4Parse
  `CUE4Parse-Conversion/Dto/MeshLodDto.SkeletalMesh.cs` ile aynı yöntem:
  vertex → owning section (BaseVertexIndex + NumVertices aralığı) →
  BoneMap[idx] → ref-skeleton joint. 4-slot normalize (ağırlık en-yüksek 4
  influens seçimi; u8/u16 ağırlık normalize).

**Web platformu:**

- **mesh.ts (faz 3b):** parseUassetMesh SkeletalMesh yolu +
  parseSkeletalRenderData + parseSkeletalMaterial + parseReferenceSkeleton +
  parseSkelSectionRenderItem + parseMultisizeIndexContainer +
  parseSkinWeightVertexBuffer + decodeSkinWeights + buildInfluences +
  parseClothVertexBuffer + parseSkinWeightProfilesData + parseSkelStreamedData +
  skipSkelAvailabilityMeta (FSkinWeightVertexBuffer.MetadataSize birebir) +
  parseSkelLodRenderItem / parseSkelLodRenderItemLegacy. MeshVersionGates'e
  skelCustom/animVer/ue5MainVer/fortniteVer/releaseObjVer/recomputeVer/coreVer/
  specialVer/useNewSkelCookedFormat/filterEditorOnly eklendi (+8 GUID); kepenkler
  ve asla-throw politikası korunur; eski model formatı (< 4.19) ve editor paket
  (editor verisi stripped değil) için dürüst duruş.
- **GLB skin (skinned mesh export):** JOINTS_0 (u16 VEC4) + WEIGHTS_0 (f32
  VEC4) + skins[0] inverseBindMatrices (bind pozlardan global zincir tersi;
  kolon-major MAT4) + bone node hiyerarşisi (translation/rotation/scale +
  children) + mesh node'larına skin bağlama; meshToGlb tutarlılık kontrolü.
- **/api/uploads/[id]/mesh route:** view'e bones/materials/bounds +
  bonePosesB64 (kemik başına 10 f32) + influencesB64; vertex kepenkinde
  influences eş-kesim; mesh özetine boneCount/materialCount + LOD'lara hasSkin.
- **UI:** mesh-viewer.tsx iskelet bind-poz üstü çizim (THREE.Bone hiyerarşisi +
  SkeletonHelper, mesh ile aynı Z-up→Y-up), "Iskelet" açma/kapama, ref-skeleton
  bone listesi (kaydırılabilir) + skin özeti (maks influens / çok-influenslu
  vertex sayımı); analyzer.tsx MeshPanel SkeletalMesh rozetleri (kemik/materyal/
  skin) + Mesh sekmesi artık SkeletalMesh'te de açılıyor (eski "faz 3b ayrı tur"
  uyarısı kaldırıldı).

**Doğrulama:** scripts/verify-skeletal.ts 41 PASS / 0 FAIL (F1 UE4.27 yeni
format birebir — 8v/12t, 2 kemik root/child, BoneMap joint çözümü, ağırlık
normalize, GLB skins/JOINTS_0/WEIGHTS_0/IBM/bone-node'ler; F2 .uasset+.uexp
split; F3 UE5.3 LWC double FTransform + yeni weight düzeni + morph bayrağı;
F4 UE4.22 legacy SerializeRenderItem_Legacy + eski weight düzeni + renk
buffer'ı). Regresyon: scripts/verify-mesh.ts 32 PASS / 0 FAIL. tsc/eslint temiz.

**Durum:** D-1..D-6 (6-depo entegrasyonu) tamamlandı — açık madde kalmadı
(CAPABILITIES 1.39 + 2.4-D; INTEGRATION-RESEARCH.md D-4 güncellendi).


## [0.7.4] — 2026-12-08

### Eklendi — D-4 faz 3 tamamlandı: WebGL mesh önizleme (FModel/Snooper web karşılığı) + Epic sürüm eşiği düzeltmesi

**Neden:** 6-depo entegrasyonunun (0.7.0-0.7.3) açık kalan SON maddesi:
D-4 faz 3 "WebGL mesh önizleme" (ayrı planlama). Referans doğrulaması
upstream master kaynak incelemesiyle yapıldı (kod kopyalaması yok, format
davranışı referans):

- **FabianFG/CUE4Parse** (FModel'in parse katmanı; Snooper repo bağlantısından
  teyit): `UStaticMesh.cs` (post-props sırası: strip bayrakları + bCooked +
  BodySetup + NavCollision + LightingGuid + Sockets), `FStaticMeshRenderData.cs`
  (LOD dizisi + numInlinedLODs + nanite strip + inline representations +
  distance-field blokları), `FStaticMeshLODResources.cs` (yeni format
  bIsLODCookedOut/bInlined + SerializeBuffers; legacy SerializeBuffersLegacy),
  `FStaticMeshSection.cs` (bForceOpaque 4.25+ / bVisibleInRayTracing 4.26+ /
  bAffectDistanceFieldLighting UE5.1+), `FStaticMeshVertexBuffer.cs`
  (bulk tangents + texcoords, dolgu kuralı NumVertices + NumTexCoords % 2),
  `FRawStaticIndexBuffer.cs` (is32bit + bulk bytes + HasShouldExpandTo32Bit),
  `FPositionVertexBuffer.cs` (3f float; LWC'de bile float), `FColorVertexBuffer.cs`,
  `FPackedNormal.cs` (XOR 0x80808080, 4.20+), `FPackedRGBA16N.cs` (XOR 0x8000),
  `FWeightedRandomSampler.cs` (Prob[] + Alias[] + TotalWeight), bulk başlığı
  (FByteBulkDataHeader: inline/PayloadAtEndOfFile/separate-file/64-bit/çift).
- **Epic FileVersionUE4 gerçek değerleri (KRİTİK DÜZELTME):** 3 bağımsız kaynak
  çapraz-doğrulandı — Gildor UEViewer `Unreal/UE4Version.h` + CUE4Parse
  `ObjectVersion.cs` + UAssetAPI `UE4VersionToObjectVersion.cs` aynı tabloyu
  verir: TemplateIndex_IN_COOKED_EXPORTS = **508** (eskiden yanlış 226),
  STRUCT_GUID_IN_PROPERTY_TAG = **441** (365), PROPERTY_GUID_IN_PROPERTY_TAG =
  **503** (372), INNER_ARRAY_TAG_INFO = **500** (416), ENGINE_VERSION_OBJECT =
  **336** (335), SERIALIZE_TEXT_IN_PACKAGES = **459** (265),
  ADDED_PACKAGE_SUMMARY_LOCALIZATION_ID = **516** (325). Eski yanlış eşikler
  4.13+ paketlerde aynı davranış veriyordu (empirik giriş-boyutu türetimi
  telafi ediyordu); 4.0-4.12 arasında export giriş alanı kaymasına yol
  açabilirdi. ueasset.ts eşikleri düzeltildi; mesh.ts aynı tabloyu kullanır.
- **Custom version çözümü:** paket özetindeki custom version GUID'leri artık
  yakalanıyor (ueasset.ts readSummary); FRenderingObjectVersion
  (12F88B9F-...), FEditorObjectVersion (E4B068ED-...), FUE5ReleaseStreamObject
  (D89B5E42-...) eşikleri Ar.CustomVer birebir; unversioned paketlerde
  sürüm->release düşüş tablosu (UAssetAPI mapping).

**Web platformu (sıfır-bağımlılık TS + three.js görüntüleyici):**

- **`src/lib/analysis/mesh.ts` (YENİ modül):** StaticMesh render data tam
  yürüyüşü — export önü (strip/bCooked/BodySetup/NavCollision/LightingGuid/
  Sockets) + LOD kaynakları: bölümler (materyal aralıkları + bayraklar),
  pozisyon buffer (stride/count/bulk 3f), tangent stream (düşük 2x FPackedNormal
  / yüksek 2x FPackedRGBA16N; TangentY yazılmaz), texcoord stream (half/f32 +
  dolgu), renk buffer (opsiyonel), ana/reversed/depth-only/reversed-depth/
  wireframe/adjacency index bufferları (u16/u32 + expand bayrağı), ray tracing
  geometry bulk (atlanır), WeightedRandomSampler'lar (Sections+1), non-inlined
  LOD bulk başlığı (inline payload çözümü / dosya-sonu atlaması), nanite +
  Lumen kartları + distance field: audio-visual stripped ise temiz atlama,
  değilse dürüst duruş (mesh verisi zaten alınmış). Kepenkler: 8 LOD / 512
  bölüm / 4M vertex / 12M index / 512MB bulk; asla-throw (her kesme notes'a).
  Ayrıca `probeMeshExports` (hafif StaticMesh/SkeletalMesh taraması).
- **SkeletMesh:** tespit edilir + dürüst not ("faz 3b ileri vade"); tam
  serileştirme ayrı tur (FSkeletalMeshRenderData/chunks/skin weights büyük).
- **GLB yazıcı** (`meshToGlb`): binary glTF 2.0 — POSITION/NORMAL/TEXCOORD_0
  accessors (min/max hesaplı), bölümler primitive (materyal başına), u16/u32
  index, 4-bayt hizalama, JSON+BIN chunk'ları; LOD filtresi.
- **OBJ yazıcı** (`meshToObj`): v/vt/vn + bölümler g/usemtl/f (1-tabanlı).
- **`/api/uploads/[id]/mesh` route (YENİ):** kardes .uexp eşleştirme (aynı
  parentId klasör grubu / parent'sız en-yeni; yanıt meta), kardes .usmap
  eşleştirme (assetdeep ile aynı), birleşik akis (asset+uexp — UAssetAPI
  yönetimi), `?format=json|glb|obj`, `?lod=N`, `?export=i`, `?newformat=1|0`
  (4.21-4.23 belirsizliği), `?full=1` (viewer 400k vertex kepenki kaldırır).
- **ueasset.ts:** export girişlerine `dataPos` (property yürüyüşü bitişi —
  render data başlangıcı); export tablosu türetimine GEVŞEK mod (cooked
  paketlerde export verisi .uexp'e taşar — split yüklemede Asset/Mesh tespiti
  artık çalışır; dürüst not).
- **UI:** "Mesh" sekmesi (analyzer.tsx MeshPanel) — three.js WebGL görüntüleyici
  (orbit kontrol, wireframe, bölüm görünürlüğü, Z-up->Y-up, otomatik
  çerçeveleme, 8-renk bölüm paleti), istatistikler (export/sürüm/vertex/üçgen),
  LOD seçici, LOD/bölüm tabloları, dürüst notlar, GLB/OBJ indirme; MeshViewer
  dinamik import (ssr:false).
- **Analiz hattı:** uasset/umap için `meshProbe` özeti (StaticMesh/SkeletalMesh
  export taraması + not satırı).

**Doğrulama:**

- `scripts/verify-mesh.ts` (YENİ): sentetik cooked StaticMesh fixture'ları
  (küp: 8 vertex / 12 üçgen / 1 bölüm; half UV + dolgu kuralı; packed normal
  XOR; reversed trio; RT bulk PayloadAtEndOfFile; sampler'lar) —
  **32 PASS / 0 FAIL**:
  - Fixture 1: UE4.27 tag'li tek dosya — pozisyon/index/UV/normal/bölüm alanları
    birebir; GLB magic/uzunluk/accessor min-max; OBJ satır sayıları.
  - Fixture 2: .uasset+.uexp split (birleşik akis) + uexp'siz dürüst hata.
  - Fixture 3: UE5.3 — nanite strip atlama notu; LWC altında pozisyonlar yine 3f.
  - Fixture 4: UE4.22 legacy format (zorlama; Strides yok, expand yok).
  - Fixture 5: probe regresyonu.
- Regresyon: verify-unversioned.ts 30 PASS / 0 FAIL; verify-kismet-usmap.ts
  38 PASS / 0 FAIL (ueasset.ts eşik düzeltmesi + gevşek türetim davranışı
  değişmedi).
- `bun run lint` temiz; `bunx tsc --noEmit` yeni dosyalarda 0 hata (baseline
  korundu).
- Canlı API: SM_Cube.uasset + SM_Cube.uexp klasör yükleme -> analiz notu
  ("StaticMesh export ... Mesh sekmesi") + meshProbe; /mesh JSON (8v/12t/1s,
  pozisyonlar birebir, uexp: sibling), GLB (magic glTF, accessor min [0,0,0]
  max [100,100,100]), OBJ (v/f satırları) — hepsi 200.
- Agent-browser uçtan uca: Mesh sekmesi açılır, WebGL canvas 816x418 render
  eder, wireframe + bölüm görünürlüğü çalışır, mobil 390x844 düzeni sağlam,
  footer yapışkan, konsol/sayfa hatası yok, Asset sekmesi regresyonsuz.

**CAPABILITIES:** yeni 1.38 bölümü; 2.4-D tablosunda D-4 "TAMAMLANDI 0.7.0 +
0.7.1 + 0.7.4 faz 3 (WebGL mesh önizleme)". 6-depo entegrasyonunda (D-1..D-6)
açık madde KALMADI; SkeletalMesh tam serileştirme "faz 3b" olarak ayrı
araştırma turu not edildi (2.4-D D-4 satırında). README sürüm satırı 0.7.4.

## [0.7.3] — 2026-12-07

### Eklendi — D-3 "ileri vade" tamamlandı: unversioned .uasset property yürüyüşü (.usmap schema)

**Neden:** 6-depo entegrasyonunun (0.7.0-0.7.2) son açık maddesi: D-3'te
"unversioned property yürüyüşü ileri vade" olarak not edilen schema tabanlı
okuma. Son işlem denetimi: 0.7.2'de .usmap seması yalnızca görüntüleniyordu;
unversioned asset'lerde property listesi boş kalıyordu (notes: ".usmap gerekir").

**Referans doğrulaması (upstream master, birebir):** UAssetAPI
`Unversioned/FUnversionedHeader.cs` (+ Epic `UnversionedPropertySerialization.cpp`
bağlantısı), `Unversioned/FFragment.cs` (16-bit pack alanları),
`MainSerializer.cs` Read() unversioned kolu (fragment ilerletme + practicing-index
super sema yürüyüşü + zero maske), `PropertyTypes/` tip-başına değer formatları
(BoolPropertyData ReadBooleanByte, BytePropertyData usmap-enum→FName/yoksa-1B,
MapPropertyData numKeysToRemove+entries, OptionalPropertyData ReadBooleanInt,
SoftObjectPropertyData FString, StructPropertyData ReadNTPL/custom,
ArrayPropertyData unversioned struct elemanları, FieldPathPropertyData→FFieldPath,
TextPropertyData modern FTextHistory), `ExportTypes/Export.cs`
GetClassTypeForAncestry (schema adı = ClassIndex çözümü), `Unversioned/Usmap.cs`
GetSchemaFromName.

**Web platformu (sıfır-bağımlılık TS; kod kopyalama yok, format davranışı
referans):**

- **`src/lib/analysis/unversioned.ts` (YENİ modül):** FUnversionedHeader okuyucu
  (16-bit fragment akışı: skip[6:0] | hasZeroes[7] | isLast[8] | valueNum[15:9];
  zero maske 1B/2B/4n-B, LSB-first) + schema tabanlı property yürüyüşü:
  - Fragment ilerletme birebir: `while (propIndex > frag.LastNum) sonraki-fragman`;
    practicing-index schema.PropCount'u aşarsa super semaya iner (ziyaret seti +
    döngü koruması).
  - Zero maske biti 1 → property "(sifir)" değerli, VERİ TÜKETMEZ (InitializeZero
    semantiği).
  - Değer okuyucular (tag yok): Bool(1B), Int8/16/32/64 + UInt16/32/64,
    Float/Double, Byte (usmap enum → FName; yoksa 1B), Enum/Name (FName),
    Str/Utf8/Ansi (FString), Object/Weak/Lazy/Asset/Interface/Class (i32 pkg),
    SoftObject (FString), Delegate (pkg+FName), Multicast (count + çiftler),
    FieldPath (i32 count + FName'ler + i32 owner), Text (modern FTextHistory:
    None/Base/StringTable/RawText/OrderedFormat/ArgumentFormat/Transform/AsNumber;
    FFormatArgumentValue byte-tipli), Optional (i32 bayrak + inner),
    Array/Set (i32 count; struct elemanlarda HER eleman kendi header'ı),
    Map (numKeysToRemove + entries).
  - Özel struct formatları (HasCustomStructSerialization kapsamı): Vector,
    Vector2D/2f/4/4f, Rotator, Quat, Plane, Matrix, LinearColor, TwoVectors,
    Box (min+max+1B), Color (i32→#RRGGBBAA), Guid, DateTime/Timespan (i64),
    FrameNumber, FrameRate, IntPoint, IntVector, IntVector4, FloatRange,
    DoubleRange, Int32Range + FSoftObjectPath (index/FName+FName+FString formları).
  - Kepenler + asla-throw: header 4096 fragment, bag 5000 prop, toplam 200k,
    derinlik 12, array 4096 gösterim, map 2048, text argüman 64.
- **`ueasset.ts`:** `parseUassetDeepInfo(buf, mappings?)` opsiyonel usmap
  parametresi; özet SoftObjectPathsCount/Offset alanları artık yakalanır +
  SoftObjectPathList okuyucu (UE5.1+ TopLevelAssetPath = 2 FName formu dahil);
  unversioned export'larda schema yürüyüşü + sonrasında Kismet denemesi;
  schema adı = export className (ClassIndex çözümü, UAssetAPI birebir);
  usmap yoksa 0.7.2 davranışı aynen (dürüst not + yalnızca Kismet).
- **`assetdeep` route:** kardes .usmap eşleştirme — `?usmap=<id>` açık seçim /
  aynı parentId (klasör grubu) içinde en son geçerli usmap / parent'sız
  yüklemede en son geçerli usmap (yanıt `usmap` meta alanı: explicit/sibling/
  recent); `?meta=1` hızlı uç nokta (unversioned bayrağı + eşleşme, tam ağaç
  parse edilmez).
- **UI (analyzer.tsx AssetDeepTab):** unversioned + usmap eşleşmesinde teal
  rozet (".usmap eşleşti: <dosya> (N struct)"); eşleşmezse amber rozet
  ("unversioned: .usmap bulunamadı"); eşleşme varsa özet 48-export kepenkini
  aşan TAM property ağacı arka planda getirilir ve listeye uygulanır.

**Doğrulama:**

- `scripts/verify-unversioned.ts` (YENİ): sentetik unversioned uasset (UE5.3,
  PKG_UnversionedProperties) + usmap v0 üretici; **30 PASS / 0 FAIL**:
  - Test 1: fragment akışı + zero maske (Score sifir) + Vector özel struct +
    Array(Str) + Byte + FName + değer birebir (7 prop).
  - Test 2: usmap yok → dürüst not + yürüyüş yok + Kismet yine denenir.
  - Test 3: tag'li paket + usmap verilse bile davranış değişmez (regresyon).
  - Test 4: super sema zinciri (BP_Child_C → BP_Parent_C practicing-index).
- Regresyon: `verify-kismet-usmap.ts` 38 PASS / 0 FAIL (dokunulmadı).
- `bun run lint` temiz; `bunx tsc --noEmit` yeni dosyalarda 0 hata
  (baseline: astc.ts/pattern.ts/analyzer.tsx:2093 gibi önceden var olanlar).
- Canlı API doğrulama: BP_Test.uasset + mappings.usmap yükleme →
  `?meta=1` {unversioned:true, usmap:"recent", 2 struct}; tam `assetdeep`
  7 prop birebir (Health 75.5, Name "oyuncu", Position "(1.5, 2.5, 3.5)",
  Tags[2], Score "(sifir)", Flag 7).

**CAPABILITIES:** yeni 1.37 bölümü; 2.4-D tablosunda D-3 "TAMAMLANDI 0.7.0 +
0.7.2 faz 2/3 + 0.7.3 faz 4 (unversioned schema yürüyüşü)"; README sürüm
satırı 0.7.3. 6-depo entegrasyonunda (D-1..D-6) açık kalan tek madde:
D-4 faz 3 WebGL mesh önizleme (ayrı planlama - bkz. CAPABILITIES 2.4-D D-4).

## [0.7.2] — 2026-12-07

### Eklendi — D-2 faz 2 (Zydis vendoring + `--asm`) + D-3 faz 2/3 (Kismet bytecode + .usmap sema)

**Neden:** Öneri havuzu 2.4-D'nin açık kalan maddeleri (6-depo entegrasyonunun
son fazları). Referans doğrulaması upstream kaynak incelemesiyle yapıldı:
CUE4Parse `KismetExpression.cs`/`EExprToken.cs`/`UsmapParser.cs` +
UAssetAPI `StructExport.cs`/`AssetBinaryReader.cs`/`EGame.cs` sürüm
eşlemeleri (hafızadan yazılan tabloların kaynak-temelli düzeltmesi).

**C++ motoru (DumperPro):**

- **D-2 faz 2 Zydis v4.1.1 vendoring** (`vendor/zydis/`): Zycore bağımlılığı
  dahil (99 dosya: include/src/Generated tabloları + LICENSE×2 + VENDOR.md;
  .git/docs/examples/tests/msvc temizlendi). C11 + ZYDIS_STATIC_BUILD +
  ZYCORE_STATIC_COMPILE; 18 Zydis + 13 Zycore C TU g++ motoruna bağlanır
  (tam regresyon EXIT 0; CMakeLists `zydis_vendor` static lib hedefi).
- **`--asm <file> [offset] [len]`** (`src/asm/AsmTool.{h,cpp}` + main.cpp):
  x86-64 Intel sözdizimi listeleme (ADDR/BYTES/INSTRUCTION), 1 MiB girişe
  8192 komut kepeni, `db 0xFF` fallback + **`--asm-json`**
  (addr/offset/length/bytes/text/bad). `--modules` asm kaydı.
  Doğrulama: call/jz/vmovups/syscall blob'u birebir (uzunluklar + rip-goreli
  hedef çözümü), `--asm-json` JSON-geçerli, offset/len argümanları.

**Web platformu (sıfır-bağımlılık TS; kod kopyalama yok, format davranışı
referans):**

- **D-3 faz 2 Kismet bytecode okuyucu** (`kismet.ts` + `ueasset.ts` bağlama):
  - Opcode tablosu CUE4Parse `EExprToken.cs` birebir (UE4+→UE5.8; 0x00
    LocalVariable … 0x73 AutoRtfmAbort) + her komut için upstream
    doğrulamalı operand düzenleri (değişken ref'leri, çağrı param
    listeleri, StructConst/ArrayConst/MapConst/SetConst kapsayıcıları,
    SwitchValue, TextConst FScriptText, Context, InstrumentationEvent,
    AutoRTFM).
  - KismetPropertyPointer sürüm eşiği: UE4.26+ (FileVersionUE4 ≥ 522,
    CUE4Parse EGame.cs eşlemesi) veya UE5 → FFieldPath (count + FName'ler +
    owner); öncesinde ham i32 FPackageIndex — ilk okumada sahicilik
    kontrolü, anomalide dinamik legacy düşüşü + not.
  - Script konumu: property listesinden sonra i32 iCodeSize + i32
    storageSize + storage (UAssetAPI StructExport.Read); UStruct sınıf
    kepeni (Function/UbergraphPage/BlueprintGeneratedClass/ScriptStruct);
    unversioned asset'lerde de çalışır. `readTagListClean`: None
    sonlandırıcısında pozisyon korunur (script başlığı okunur), hata
    yolunda eski tüket-davranışı.
  - Tek-satır metin üretimi (`let member Health = 42i`,
    `pure Function(1.5f, 7b)`, `callvirt MoveForward(self, name Attack)`)
    + calls/vars özetleri; kepenkler: 2000 komut / derinlik 24 / 50k op;
    bilinmeyen opcode → durust durus (stopReason).
  - API: `UassetExportEntry.kismet/insns` (DB 64 komut, route 512 komut);
    "Asset Derinligi" panelinde `kismet N` rozeti + komut listesi +
    çağrı rozetleri; arama çağrı adlarını da tarar.
- **D-3 faz 3 .usmap okuyucu** (`usmap.ts` + detect.ts + route + UI):
  - Konteyner CUE4Parse UsmapParser.cs birebir: u16 magic 0x30C4, u8
    sürüm 0..5, hasVersioning + FEngineVersion + FPackageFileVersion
    (UE4/UE5) + custom versions + NetCL; sıkıştırma None/Brotli/Zstd
    (node:zlib; Oodle → durust not) + compSize/decompSize.
  - Payload: isim LUT, enumlar (LargeEnums + ExplicitEnumValues), struct
    şemaları (EPropertyType ordinal tablosu + tip-başına ek alanlar).
  - `GET /api/uploads/[id]/usmap` (+`?json=1`) + "usmap" sekmesi (stat
    kartları, sürüm/sıkıştırma/sürüm rozetleri, struct/enum tabloları,
    arama, JSON indirme).
  - Sınır: unversioned .uasset + .usmap eşleştirmesi (schema-tabanlı
    property yürüyüşü) ileri vade — yalnızca sema görüntüleme.

**Doğrulama:**

- `scripts/verify-kismet-usmap.ts`: sentetik uasset (UE4.27 FFieldPath +
  UE4.23 legacy i32) birebir 5 komut/metin + calls/vars; sentetik usmap
  (v5 ham + brotli + kırpılmış durust hata) — **38 PASS / 0 FAIL**.
- agent-browser E2E: kismet fixture upload → "Asset (1)" sekmesi → export
  açılır → "Kismet bytecode / tam cozuldu" + 5 komut metni birebir;
  usmap fixture upload → "usmap (1)" sekmesi → MyStruct props +
  EAttackType (Melee, Ranged) + arama filtresi; mobil 390px yatay taşma
  yok; konsol hatasız; `bun run lint` temiz.

## [0.7.0] — 2026-12-05

### Eklendi — 6-depo entegrasyonu (web sekmeleri) + C++ graf/serve genislemesi

**Neden:** Kullanici istegi: 6 GitHub deposu (AssetRipper.TextureDecoder,
zydis, UAssetAPI, FModel/Snooper, EpicManifestParser, Ben.Demystifier)
"ozellik/fonksiyon/cozucu/cikarici/gosterici" olarak platforma eklenecek
sekilde incelendi; plan `docs/INTEGRATION-RESEARCH.md`, kayit
CAPABILITIES 1.34 + 2.4-D.

**Web platformu (sifir-bagimlilik TS; kod kopyalama yok, format davranisi
referans):**

- **D-1 Doku cozucu (TextureDecoder davranisi):** `texture.ts` — DDS/KTX/
  KTX2/PVR/ASTC konteyner tani + BC1/BC3/BC4/BC5 + ETC1/ETC2 yazilim cozum
  (BC7/BC6H/ASTC faz 2) + kendi PNG encoder + `/api/uploads/[id]/texture`
  (kanal izolasyonu `?ch=r|g|b|a`) + "Doku" sekmesi (PNG indir, durust
  cozulemez uyarisi).
- **D-3 UE asset derin okuyucu (UAssetAPI davranisi):** `ueasset.ts` —
  PackageFileSummary + isim tablosu + import/export tablolari + export
  basina FPropertyTag yuruyusu (14 property tipi) + JSON disa aktarma +
  `/api/uploads/[id]/assetdeep` + "Asset Derinligi" gorunumu (yazma yok).
- **D-5 Magaza manifestolari (EpicManifestParser davranisi):**
  `storemanifest.ts` — Epic .manifest (legacy 0x44AF44 + modern) + .item/
  .cloudappmanifest JSON + BuildManifest.xml + Steam .acf (vdf.ts) + depot
  manifest (yuzeyel) + GOG galaxy JSON + "Magaza Manifestolari" sekmesi.
- **D-6 Cokme gunlugu (Ben.Demystifier semantigi):** `crashlog.ts` — .NET/
  Mono stack demystify (async/lambda/localfunc/jenerik/dusuk-degerli frame
  ayiklama) + Unity player.log / UE fatal/assert / dotnet istisna
  gruplama + platform ipuclari + "Cokme Gunlugu" sekmesi. **Faz 2:**
  `demystifyAnalysisError` — analiz hatti hatalarini "ne oldu - neden -
  ne yapmali" zincirine cevirir; rapor "Kismi parse uyarilari" bu formatta
  (12 bilinen kalip + genel dusus).
- **D-4 pak v10/v11 derin dizin indexi (FModel/CUE4Parse hizasi; GPL-3 kod
  YOK):** `pakindex.ts` + `/api/uploads/[id]/pakindex` + "Pak Dizini"
  paneli — birincil index onundeki tam FPakEntry + FPakPrimaryIndex
  alanlari + FPakFullDirectoryIndex (UE sayaci + sayaçsız fallback) +
  klasor agaci/filtre/arama/JSON indirme; **AES-256-ECB sifreli index
  cozumleme** (kullanici 64-hex anahtari, istek omru; yanlis anahtar
  dogrulamayla yakalanir); zlib birincil index; Oodle durust hata.
  **Duzeltme:** footer `bEncryptedIndex` v9+ okumasi: guid(16B) SONRASI
  enc bayragi magic'e komşu (PakLister.cpp ile ayni; eski -17 ofseti
  guid ilk baytini okuyordu — `gamefiles.ts` de duzeltildi).
- **D-2 faz 1 disasm uzantisi (zydis referansli kapsam):** `disasm.ts` —
  VEX (C4/C5) cozumu: yaygin AVX mnemonicleri (vmovups/apd/aps/dqa/dqu,
  vadd/mul/sub/min/div/max/sqrt ps/pd/ss/sd, vshufp/vcmpp* imm8,
  vpcmpeq*, vucomis, vcvtsi2ss/sd, vcvtts*2si) + bilinmeyen
  VEX/0F-38/0F-3A icin ModRM-tabanli MINIMUM UZUNLUK cozumu (akis
  kaymasi onlenir) + POPCNT/LZCNT/TZCNT/AES-NI/MOVBE/PTEST/PCLMULQDQ/
  PALIGNR/blend* + `AsmInsn.rel` yapisal E8/E9/EB+jcc hedef gostergesi.
  Duman dogrulamasi: 11 sentetik case PASS (uzunluk + metin + rel).

**C++ motoru (DumperPro):**

- **A-5** `--serve` GET /graph (gomulu JSON + vanilla JS SVG cagri grafigi,
  arama/tooltip) + /dashboard + /out rotalari — "basit hizli performans
  GUI" ilk adimi (C maddesi ilk adimi TAMAM).
- **A-6** DEX cagri grafigi (class_defs->class_data->code_item, invoke-kind
  35c/45c).
- **A-7** functions.json UFunction callees (native E8 rel32 + BP EX_*).
- **A-8** il2cpp VA->"Ns.Class:Method" graph dugum adlandirma.
- **B-4** `--cfg` temel blok grafigi + dongu ozeti (decoder-free jcc).

### Guncellendi

- CAPABILITIES: yeni 1.34 bolumu; 2.4-D tablosunda D-1..D-6 durumlari
  (D-2 faz 1, D-4 faz 1+2 tamam; D-6 faz 2 dahil tamam); C maddesi ilk
  adimi kapatildi; 1.8'e 0.7.0 sekmeleri eklendi.
- README surum satiri 0.7.0'a cekildi.

## [0.7.1] — 2026-12-05

### Eklendi — D-1 faz 2 (BC7/BC6H/ASTC cozuculer) + D-4 faz 4 (IoStore .utoc derin cozumleme)

**Neden:** Oneri havuzu 2.4-D'nin acik kalan "ileri vade" maddeleri (6-depo
entegrasyonunun tamamlanmasi). Son islem denetimi: 0.7.0'da D-1'de yalnizca
BC1-BC5/ETC cozuculer vardi, D-4'te .utoc yuzeyel parse ediliyordu.

**Web platformu (sifir-bagimlilik TS; tablolar upstream kaynaklardan
programatik dokuldu, kod kopyalamasi yok):**

- **BC7 cozucu** (`bc7.ts` - yeni modul): tum modlar 0-7; 2/3 alt-kume
  partition tablolari (128 desen, 128/129 fix-up), P-bit, MSB replikasyonu,
  rotasyon + index secim; DDS DX10 (98/99) + KTX BPTC hatlarina bagli.
- **BC6H cozucu** (UF16/SF16): tum modlar 0-13; mod switch govdesi bcdec.h
  (MIT) switch'inden PROGRAMATIK dokum (220 alan-okuma op'u; read_bits_r
  ters-bit okumalari dahil); delta/transform + unquantize + finish_unquantize
  + rygorous half->float; RGBA8 kepenk politikasi (0..1).
- **ASTC LDR cozucu** (`astc.ts` - yeni modul): void-extent (LDR uniform;
  F16/HDR gri), LDR CEM'ler 0,1,4,5,6,8,9,10,12,13 tam (mavi-daralma+takas,
  base+scale, CEM 10 alfa dogrudan), HDR CEM'ler gri kepenk + sayac; ISE
  trit/quint (Arm portable yolun portu); blok mod tablosu; partition hash52;
  agirlik unquantize (12 seviye) + bilinear infill; dual-plane; renk quant
  seviye secimi + 17 unquant tablosu; 16-bit interp -> u8.
- **Dogrulama (referans donanimli)**: BC7/BC6H - bcdec.h C referansi ile
  905/905 vektor birebir (389 BC7 tam bayt); ASTC - Arm astc-encoder
  (Apache-2.0, "none" SIMD) ile 4x4/5x4/6x6 gradyan+rastgele goruntu
  64/64 blok birebir u8; DDS DX10->BC7 hatti 393/393 blok; sentetik
  void-extent/hata bloklari; 2400 blok fuzz (0 cokus).
- **texture.ts**: decodeTexture'a BC7/BC6H/BC6H_SF case'leri + ASTC_WxH dali
  (blok sabit 16 B); "Doku" sekmesi tüm yeni formatlarda PNG + kanal
  izolasyonuyla calisir.
- **IoStore .utoc derin cozumleme** (`gamefiles.ts`): TocEntry duzeni
  DUZELTILDI (21 B/girdi: ChunkId 12 + Flags 1 + Offset@13 + Size@17; eski
  20 B duzen Flags'i offset'in icine okuyordu); header genisletildi
  (blockEntrySize@20, PartitionSize i64@24, PartitionCount@32,
  CompressionMethodNameCount@33, CompressionBlockSize@36, bEncryptedIndex@56,
  bIndexed@57); **dizin indexi (UE5.1+)**: paket adlari -> chunk kimlikleri
  (ad + chunkId hex + offset + size; klasor sayimi; akil-saglik kepenkleri);
  chunk tipi sayimi; UI: "bIndexed"/"index sifreli" rozetleri + chunk tipi
  sayim rozetleri + **Paket Adlari paneli** (`UtocPackagePanel`: arama +
  JSON indirme). Dogrulama: sentetik v3 fixture birebir (4 paket adi + 2
  klasor + census).

### Guncellendi

- CAPABILITIES: 1.35 bolumu + 2.4-D tablosunda D-1 "TAMAMLANDI 0.7.1 faz 2",
  D-4 "TAMAMLANDI 0.7.1 faz 4"; README surum satiri 0.7.1.

## [0.6.9] — 2026-12-04

### Eklendi — PE32 (x86) destegi: PEFile + cagri grafigi + xref (A-3)

**Neden:** Oneri havuzu A-3: eski 32-bit oyun exe'leri/dll'leri `--graph` /
`--flow` / `--graph-xref` hattina girmede (PEFile 0x10B magic'i reddediyor
ve graph yalnizca x64 kabul ediyordu).

- **PEFile**: PE32 optional header (magic 0x10B): ImageBase u32 @+28, data
  dizinleri @+96; `Machine()` (0x014C i386 / 0x8664 x64) + `IsPe32Plus()`;
  Imports thunk 4 B (ordinal bayragi 0x80000000, IAT slot ftRva + j*4);
  TLS32 (4-B alanlar + 4-B callback VA'leri).
- **CallGraph/akis izi x86 dali**: `out.arch="x86"|"x64"`; E8 rel32 taramasi
  (kodlama iki mimaride ayni); IAT cagrisi `FF 15 <disp32>` mutlak slot;
  dize referanslari x86 mutlak desenleri (68 push imm32 / A1 / 8D/8B
  modrm05); akis izi fazlari ayni sema.
- **Xref x86 dali**: fonksiyon govdesi dize-referans + api ters indeks
  mutlak slotVA ile.
- **Dogrulama**: `tests/graph_harness.cpp` 60 -> 98 check (98/98 PASS);
  sentetik PE32 fixture (graph_test32.dll: .pdata yok -> E8 yolu, FF 15
  [abs] importlar, push imm32 dize ref'leri); regresyon xref 44/44 PASS.

Format: [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) — semantik sürümleme (MAJOR.MINOR.PATCH).

## [0.6.8] — 2026-12-04

### Eklendi — Scatter/batch okuma (A-1) + ELF canlı snapshot hattı (A-2)

**Neden:** Öneri havuzu 2.4'ün "önce bunlar" sırasındaki iki maddesi: A-1
("`process_vm_readv` toplu (iovec) okuma ile ModuleImage snapshot
hızlandırma") ve A-2 ("ELF dump hattı: `--process` Linux'ta ELF ana modül
snapshot → UE4SO tarzı çıktı").

- **A-1 `IMemoryReader::ReadScatter`**: yeni toplu okuma sözleşmesi
  (`ScatterRange*` + tam okunan aralık sayısı; kismi aralıklar sayılmaz) +
  `SupportsScatter()`. `ProcLinuxReader` tek `process_vm_readv` çağrısında
  1024 aralığa kadar okur (IOV_MAX); `ModuleImage::LoadFromReader` snapshot
  artık 64×1 MB chunk'i tek syscall'da alıyor (500 MB modül: 500 pread → 8
  ReadScatter). EINTR yeniden deneme, ENOSYS/EINVAL'de otomatik sıra
  okumaya düşüş (eski kernel), delikli batch'te sayfa (4 KiB) granulariteyle
  tekil toparlama — alt-delik sayfalar sıfır doldurulur, delikten sonraki
  aralıklar tekil denemeyle toparlanır. Windows/kernel/leech/rsp
  reader'ları default sıra döngüsünden yararlanır (davranış değişmedi).
- **A-2 ELF canlı snapshot hattı**: Linux'ta ana modül PE değil ELF olduğu
  için eski akış "module image is not a x64 PE" ile kesiliyordu. Yeni
  `ModuleImage::IsElfImage()` + `main.cpp RunElfDumpMode`: `<name>_mapped.so`
  (uniform snapshot; Il2CppDumper/UE4SO kaynak), `elf_report.txt` (Türkçe
  rapor: mimari/tip/entry/PT_LOAD/PT_DYNAMIC/dynsym/UE sürüm dizesi/IL2CPP
  ipucu/ileri-adım komutları), `result.json` (status=elf-dump).
- **Yeni UniFormat mapped-ELF çözümleyicileri**: `ParseElfMapped` (Ehdr/phdr/
  PT_LOAD/PT_DYNAMIC facts) + `ParseElfDynSymMapped` (dynsym çıkartımı;
  toplam sayı DT_HASH nchain → DT_GNU_HASH bucket/chain yürüyüşü → sezgisel
  tarama). Bias otomasyonu tek kural ("val >= bias ? val - bias : val") ile
  üç senaryoyu çözer: EXEC non-PIE (mutlak link VA), PIE exe + glibc (rtld
  `.dynamic` işaretçilerini relocate eder → çalışma VA), .so + bionic
  (relocate edilmez → image-relative).
- **Linux modül tabanı düzeltmesi**: ProcLinuxReader modül gruplaması artık
  tüm izinli aralıkların min-başlangıcını alıyor (yalnızca 'x' aralıkları
  tabanı .text'e kaydırıyordu; ELF başlığı r--p headers segmentinde yasar);
  modül sayımı için yolun en az bir 'x' aralığı şartı korundu (locale-archive
  gibi salt-veri eşlemeler modül sayılmaz).
- **Doğrulama**: `tests/proclinux_harness.cpp` 21 → 48 check (**48/48
  PASS**): ReadScatter çoklu aralık/sıfır-uzunluk/delikli-batch, sentetik
  mapped-ELF fixture (DYN tipi, DT_HASH nchain=3, sembol ad/tip/bağ/value
  birebir), çocuk exe ELF snapshot (IsElfImage + mapped parse + diske
  yazım); e2e: `--pid <sleep>` (PIE exe, 69 dynsym GNU-hash) + `--module
  libc.so` (1.90 MB snapshot, 3162 dynsym DT_HASH, runtime VA'li semboller);
  regresyonlar graph 60/60, xref 44/44, fn/cdo/sig_shape/bp + pak e2e tümü
  PASS; sürüm 0.6.8.

## [0.6.7] — 2026-12-04

### Eklendi — String/API xref ters indeks (`--graph-xref`) + anti-cheat/packer raporu genişletmesi

**Neden:** Öneri havuzu 2.4'ün yüksek öncelikli açık maddeleri: B-5 ("String
xref modülü: tüm .rdata dizelerinin referans edildiği fonksiyonlar — ters
indeks JSON"), A-4 ("çagri grafigine xref tablosu: string→fonksiyon ve
api→fonksiyon ters indeks + `--graph-xref <sorgu>`") ve B-6 ("anti-cheat/
packer raporu genişletme: import tablosundan bilinen AC DLL imza listesi +
entropy paket ipuçları rapor sekmesine").

- **Yeni modül `src/graph/Xref.{h,cpp}`** (B-5 + A-4): CallGraph fonksiyon
  keşfi üzerine ucuz katman — (1) veri bölümlerinin TAM dize havuzu
  (ASCII ≥ 4 + UTF-16LE ≥ 4; 32768 dize / 16 MiB-bölüm kepeni), (2) tüm
  fonksiyon gövdesi lea/mov reg,[rip+disp32] hedef-VA taraması → (dize →
  referans veren fonksiyonlar + site VA'ler) ters kenarı (CallGraph'ın
  düğüm-başına 8-dize kepenini aşan referanslar dahil), (3) API ters indeks:
  PE IAT kenarları + ELF PLT kenarları (plt node VA ↔ api eşlemesi; PLT
  apilerinde slotVa=0 çakışması böylece çözülür)
- **CLI `--graph-xref [metin]`**: opsiyonel metinle case-insensitive alt-dize
  sorgusu (dize + api adları; "bu dizeyi kim kullanıyor" tek komut) — çıktılar
  `xref.{txt,json,csv}` (+ sorgu verildiyse `xref_query.txt`); `--graph-max`
  kepenini paylaşır
- **Anti-cheat/packer genişletmesi (B-6)**: `SecurityHintsFromImports` AC
  listesi 5→15 (XIGNCODE3, nProtect GameGuard, FACEIT, ESEA, mhyprot,
  Tencent ACE, TenProtect, NetEase NEAC, PunkBuster, FairFight) + anti-debug
  API tespiti (IsDebuggerPresent / CheckRemoteDebuggerPresent /
  NtQueryInformationProcess / NtSetInformationThread) + VMProtect/Themida
  koruma etiketleri; `PackerHintFor` 8 yeni packer bölüm imzası (MPRESS,
  PECompact, FSG, UPack, MEW, Obsidium, Boom, yoda); web `engine.ts`
  ANTI_CHEAT marker listesi hizalandı
- **Doğrulama**: `tests/xref_harness.cpp` **44/44 PASS** (PE: dize VA, entry
  + f_b rip-referansları, IAT slot VA + çağıran eşleşmesi, case-insensitive
  sorgu, JSON/CSV/TXT şema; ELF: .rodata VA + func2 referansı + PLT
  exit←func1 + site VA); CLI e2e `--graph-xref "data.pak"`; regresyonlar
  graph 60/60, proclinux 21/21, fn/cdo/sig_shape/bp + pak/axml e2e tümü PASS

## [0.6.6] — 2026-12-04

### Eklendi — Çağrı grafiği (`--graph`) + program akış izi (`--flow`) + Linux proses okuma

**Neden:** Kullanıcı istekleri: (1) "dosyada API'leri-bağlı yolları-bunları
çağıranlar ve bunların çağırdıkları ... graph gösterimi adresleriyle birlikte
çağrıların birbirini gösteren bağlılıklarla", (2) "programın açılış ve
sonrasındaki çağrılar ve süreci, programın kapanmasına doğru sıralanmış akışı
fonksiyon/dizin/string/çağrı/hesaplama açıklamalı gösterecek çözümleme modülü",
(3) "Windows dışında diğer sistem API'lerini araştır, incele, doğrula,
projemize ekleyebilir miyiz", (4) "basit hızlı performans GUI versiyonunu
yapılacaklar listesine kaydet".

- **Yeni modül `src/graph/CallGraph.{h,cpp}`**: PE x64 (.pdata)/ELF64 (dynsym)
  fonksiyon keşfi; E8/E9/FF 15 kenar taraması (site VA kayıtlı), IAT slot
  eşleme (`PEImportDll.iatRvas` yeni), ELF PLT çözümü (.plt + .rela.plt +
  .dynsym → "plt:open" düğümleri), RIP-goreli dize referansları, tahmini
  hesaplama-yoğunluk skoru; çıktılar `callgraph.{txt,json,dot,csv}`
- **Akış izi (`--flow`)**: TLS/init_array → entry → DFS pre-order keşif sırası
  → exit/fini_array fazları; her adım Türkçe açıklamalı (API kategorisi, dize
  kategorisi "dizin/dosya yolu", hesaplama notu); `flowtrace.{txt,json,dot}`
- **`ProcLinuxReader`** (`ProcessReader.cpp` `#elif defined(__linux__)`):
  `/proc/<pid>/mem` pread/pwrite + maps modül listesi + `--list-processes`
  Linux'ta gerçek; `tests/proclinux_harness.cpp` **21/21 PASS**
- **Web platformu**: `src/lib/analysis/callgraph.ts` + analyzer "graf" sekmesi
  (katmanlı SVG graf, düğüm arama/detay paneli, akış izi listesi) +
  `/api/uploads/[id]/graph` route; gerçek gcc .so ile PLT/kenar/akış doğrulandı
- **Araştırma belgeleri**: `docs/CROSSPLATFORM.md` (Linux/Android/macOS/iOS
  API tabloları + kabul/reddetme kararları + B-1..B-4 önerileri);
  CAPABILITIES 1.27-1.29 + 2.4 öneri havuzu (A-1..A-8 geliştirme, B-1..B-8 yeni
  yetenek) + açık madde: basit hızlı performans GUI versiyonu; RESEARCH 6-7
- **Doğrulama**: `tests/graph_fixture.py` (sentetik PE32+ x64 + ELF64) +
  `tests/graph_harness.cpp` **60/60 PASS**; regresyonlar fn/cdo/sig_shape/pak
  (CLI e2e)/axml tümü PASS; PEFile'a `EntryPointRva`/`DataDirRva/Size`
  erişimcileri (geriye-dönük uyumlu)

## [0.6.1] — 2026-12-04

### Eklendi — ELF canlı destek: GDB RSP gdbstub okuma katmanı (`--rsp`)

**Neden:** Yol haritası 2.2'nin kodlanabilir son maddesi. Android emülatöre
(`emulator -qemu -gdb tcp::5554`) veya QEMU'ya (`-gdb tcp::1234`) kök izni
gerektirmeden bağlanıp guest belleği okuyan/yazan katman — RESEARCH.md §2'nin
önerilen yolu (a); ptrace tersine mühendislik yolu (b) bilinçli olarak reddedildi.

- Yeni modül `src/core/RspReader.*`: GDB Remote Serial Protocol istemcisi;
  `IMemoryReader` arayüzünün tam uygulaması (Read/Write/Modules/
  MainModuleBase/TargetName/IsLiveProcess/IsOK/LastError)
- Paket katmanı: `$payload#csum` çerçeveleme + `+/-` ack, `QStartNoAckMode`
  pazarlığı, RLE çözümü (`*<c>`, ≤126) ve `}` + XOR-0x20 escape çözümü
  (GDB "Binary Data"; `# $ * }` karakterleri — ilk turdaki yanlış `{`+literal
  varsayımı fixture'ın `#`-içeren modül adıyla yakalandı ve düzeltildi)
- Bellek: `m addr,len` okuma (PacketSize'a göre ≤2048 bayt parçalar; kısmi
  veri DONMEZ — eşleziğe taşan okuma bütünüyle hatalı), `M addr,len:data`
  yazma (`--hex-live` canlı yama hattına bağlı)
- Modüller: `qXfer:libraries-svr4:read` XML'i çok-parçalı (m/l) okuma +
  name/segment parse; ana modül `qOffsets` (gdbserver kuralı: ana yüklenebilir
  listede yok). Modül boyutu: guest bellekteki ELF header + program header'ları
  okuyup PT_LOAD `p_memsz` sonlarından hesap (ELF32+ELF64 LE, yük-bias
  düzeltmesi) → ModuleImage snapshot hattına boyut bilgisi
- Soket: Winsock2 | POSIX (HttpServer aboneliği), 5 sn timeout, mutex'li
  Exchange, dtor'da nazik `D` detach
- CLI: `--rsp <host:port>` (tek hedef kuralı + `--list-processes` dışlaması);
  `--hex --rsp` canlı hex/typed/AOB/yama akışı ELF hedeflerde çalışır; UE SDK
  hattı PE beklediğinden ELF modülde statik-analiz hattına yönlenir (dokümanlı
  sınır)
- ModuleRegistry'e `live-rsp 0.6.1` kaydı

**Doğrulama:** sentez RSP sunucusu `tests/rsp_fixture.py` (stdlib-only; gerçek
gdbstub davranışı: RLE'li hex yanıtlar, parçalı m/l qXfer akışı, escape'li
modül adı, QStartNoAckMode, E14 eşlezik, tam-haritalı ELF64 modül bölgeleri) +
`tests/rsp_harness.cpp` (IMemoryReader sözleşmesi e2e): **32/32 PASS**.
CLI e2e: `--hex --rsp` u32/u64/float/str okumaları birebir; bağlantı/format/
eşlezik hata yolları ipucu mesajlarıyla kanıtlı; tam motor derlemesi temiz.

**Bilinçli sınırlar:** hedef durdurulmuşken okuma en güvenilir (çalışırken
okuma stub'a göre E/timeout — sessiz yanlış veri yok); UE SDK üretimi ELF
modülde bu turda kapsam dışı; `qXfer:libraries-svr4` desteklemeyen stub'larda
yalnızca ana modül görünür (qOffsets fallback).

## [0.6.0] — 2026-12-03

### Eklendi — Dummy DLL üretimi: gerçek ECMA-335 assembly yazıcısı (Il2CppDumper paritesi, saf C++)

**Neden:** Yol haritası 2.2'nin en kapsamlı kalan maddesi. Il2CppDumper bu işi
dnlib (managed C#) ile yapar; DumperPro saf C++ olduğu için aynı parite ancak
PE + CLI + metadata'yı el yazımıyla üretmekle mümkündü. Artık çıktı *derlenebilir
C# kaynak* değil, **gerçek, yüklenebilir .NET assembly** — dnSpy/ILSpy doğrudan
açar, derleme gerekmez.

- Yeni modül `src/il2cpp/AsmWriter.*`: image başına PE32 (I386) + CLI header
  (0x48, ILONLY) + BSJB v4.0.30319 (5 stream) + `#~` tablo akışı; tablolar
  Module/TypeRef/TypeDef/Field/MethodDef/Param/MemberRef/Constant/
  CustomAttribute/AssemblyRef; coded-index genişlikleri iki geçişli hesap
- `Il2CppBinaryMatch::ResolveTypeTable` — Il2CppType tablosunun düzleştirilmiş
  çözümü (kind / byref / pinned / inner / defIndex / name; v<23
  TypeDefinitionIndex, v23+ Il2CppClass name/ns → metadata eşlemesi)
- `Il2Metadata` fieldDefaultValues parse'ı (il2cpp_field_default_value 12B× +
  fieldAndParamDefData blob, cap 16 MB) — enum sabitleri Constant tablosunda
  gerçek değerlerle yazılıyor; metadata-yalnız modda yazılmaz (sessiz tahmin yok)
- İmzalar: primitive / PTR / SZARRAY / BYREF / PINNED / CLASS / VALUETYPE
  birebir; GENERICINST/VAR/MVAR/ARRAY/FNPTR → System.Object (v1 kapsamı,
  RESEARCH.md'de v2 notu)
- Attribute'lar: her DLL'e Il2CppDummyDll namespace'inde Address/Token/
  FieldOffset (Il2CppDumper seması); CustomAttribute blob Prolog+SerString;
  metod [Token]+[Address(RVA,Offset,VA)], alan [Token]+[FieldOffset], tip
  [Token]; il2cpp'de field flags olmadığından alanlar public (0x0006),
  enum'ta value__ 0x1806 / sabitler 0x0056 (belgeli varsayılan)
- IL gövdeler: ret-stub (2 bayt) + attribute ctor ldarg.0/call/ret; abstract
  RVA 0; `<Module>` ilk TypeDef + ön-RID kaydı (ileri referanslar doğru
  çözülür); cross-image tipler AssemblyRef + TypeRef
- Deterministik MVID (FNV-1a + xorshift64, RFC4122 v4) — aynı girdi aynı DLL
- result.json artifacts'a "DummyDll" eklendi

**Doğrulama:** sentez fixture `tests/il2cpp_fixture.py` (metadata v27 + x86-64
ELF64 sentez binary: CodeGenModule + MetadataRegistration + Il2CppType tablosu)
+ **bağımsız** Python okuyucu `tests/asmwriter_verify.py` (PE/CLI/BSJB/#~ satır
akışı; coded genişlikler yazıcıdan bağımsız hesap; tablo içerikleri; CA blob
parse; Constant değerleri; IL gövde; MVID): **178/178 PASS**. Regresyonlar
temiz: sig_shape 2/2, cdo harness, bp harness, AXML e2e.

**Bilinçli sınırlar (v1):** generic tipler Object imzalı; interface implements
yazılmaz; property/event tabloları yok (RESEARCH.md v2 kapsamına taşındı).

## [0.5.8] — 2026-11-22

### Eklendi — Blueprint yüzey taraması (shallow pass: flag + isim düzeyi)

**Neden:** REFERENCES.md 12.5 — BP-üretilmiş sınıflar ve fonksiyonları SDK'da
ayrıştırılmıyordu; shallow pass (baytkod/nod graf AYRIŞTIRMADAN) modding araçlaması
için somut kazanç. Bytecode ayrıştırma açıkça kapsam dışı bırakıldı (txt başlığında
"sonraki adım" notu ile).

- Yeni modül `src/dump/BpScanner.*`: GObjects yürüyüşü → IsClassObj → ClassFlags
  **biçim taraması** (sınıf nesnesinin ilk 0x100 baytı, 4 hizalı u32; UObject
  başlığı 0x00-0x2F taranmaz; `_C` son eki yalnızca ikincil kanıt — tek başına
  tespit değildir, sahte-pozitif fixture senaryosuyla test edildi)
- BP fonksiyonları: `fnFlagsOff=0x3C` — FUNC_BlueprintCallable/Pure/Event; değerler
  UAssetAPI Flags.cs + UnrealMappingsDumper unrealEnums.h kaynaklarından birebir
  doğrulandı (0x04000000 / 0x08000000 / 0x10000000)
- Çıktı: `<game>_blueprints.txt` (özet + sınıf başına fonksiyon satırları
  [Callable|Pure|Event|Native]) + SDK header marker'ı `// Blueprint uretimi
  (BP fonksiyon: N)` + fonksiyon satırlarına `// BP:` öneki; result.json
  artifacts'a kayıt; BP sınıf yoksa dosya yazılmaz (sıfır maliyet)

**Doğrulama:** python sentez fixture `tests/bp_fixture.py` (4 senaryo: BP üretilmiş
sınıf + 4 fonksiyon, natif sınıf, adı _C ama flags'siz sınıf, header dekoysi) +
gerçek hattı süren `tests/bp_harness.cpp` (CMake dışı): tüm doğrulamalar PASS —
1 BP sınıf, 2 Callable / 1 Pure / 1 Callable+Native, natif ve sahte-_C
raporlanmadı, header dekoysu atlandı, SDK marker'ları; fixture turunda yakalanan
harita taşmaları (0x100 pencere çakışmaları, 0x28'lik ufunc yazımının 0x20
aralıkla ezilmesi) düzeltildi; regresyonlar temiz (cdo/sig harness'leri PASS,
11 profil, AXML e2e), 0 yeni uyarı.

## [0.5.7] — 2026-11-22

### Eklendi — CDO değer çıkarımı: SDK'ya varsayılan değerler (ClassDefaultObject scraping)

**Neden:** REFERENCES.md 12.4 — ClassDefaultObject içerikleri kullanılmıyordu;
varsayılan değerler hem araçlama için anında motor-doğru başlatıcılar hem de güçlü bir
doğrulama sinyali (yanlış member offset makul olmayan CDO değerleri üretir).

- Yeni modül `src/dump/CdoScraper.*`: GObjects yürüyüşü → UClass filtresi → CDO
  doğrulaması (kCDOFlag + CDO->Class == UClass; eşleşmeyen "cdo_eslesmedi", yoksa
  "cdo_yok") → üye başına tipli değer çıkarımı (`DataType::Decode` yeniden kullanılır;
  bool ByteMask/FieldMask bit çıkarma, FName names çözümü, enum üye adı eşleme,
  ObjectProperty referans `Class'Path'` stili)
- Makul olmayan değer uyarıları: NaN/inf float, sointu desenler (0xCCCCCCCC),
  propsSize taşması — yanlış member offset için doğrulama sinyali
- Çıktılar: `<game>_defaults.txt` (insan-okur) + `<game>_defaults.json`
  (makine-okur, `dumperpro-cdo-defaults` v1) + SDK header'lara sınıf başına en
  fazla 3 `// default: Uye = deger` yorumu (additive); result.json artifact
  listesine kayıt; hiçbir CDO çözülemezse dosya yazılmaz (sıfır maliyet)
- Sınırlar: 512 üye/sınıf (kırpma notu), CDO penceresi 0x10000

**Doğrulama:** python sentez fixture `tests/cdo_fixture.py` (GObjects chunked + FField
model UClass + CDO'lar + UEnum) + gerçek FileReader/NameArray/ObjectArray/CdoScraper/
SDKGenerator hattını süren `tests/cdo_harness.cpp` (CMake dışı, manuel g++): 53/53
PASS — değerler bit-doğru (42 / 3.75 / bit-true / FName / enum `EMyTest::Blue`),
NaN + sointu uyarıları, `cdo_eslesmedi` atlamaları, JSON parse OK, SDK header'da
`// default: Health = 42`; main.cpp e2e (temp profil) → result.json artifacts listesi
doğrulandı; 0 yeni uyarı.

## [0.5.6] — 2026-11-22

### Eklendi — Şekil doğrulayıcılar: GWorld/GEngine/GInstance (patternsleuth-tipi)

**Neden:** REFERENCES.md 12.3 — GWorld bugün fırsatçı bulunuyordu (yalnız sınıf-adı
eşleşmesi); GEngine/GInstance hiç bulunmuyordu. Şekil tabanlı doğrulama hem sahte
pozitifleri azaltır hem de canlı araçlama için keşif katmanını genelleştirir.

**SigFinder (`src/sig/*`):**
- Genel `ShapeSpec` + `HeuristicScan_Shape` motoru; eski GWorld özel yolu aynı
  motoru kullanır (`World` + PersistentLevel şartı)
- Doğrulayıcılar (maliyet sırasıyla): sınıf adı → Super zinciri (stSuperOff,
  derinlik 16; GameEngine için "Engine" halkası zorunlu) → Outer zinciri makullüğü
  (8 seviye, null sonlanabilir) → UWorld için slot penceresi [obj+0x28,0x180):
  PersistentLevel adayının sınıf adı "Level" (offset tablosuz, şekil tabanlı)
- Oylama: adayın data-bölümündeki farklı slot sayısı oyu; tekil kazanan veya tek
  aday kabul; 2-3 eşit oy red; 4+ aday = "belirsiz, reddedildi" (eski eşik korunur)
- Yeni `FindGEngine` / `FindGInstance`; main.cpp sinyal taramasına bağlandı;
  sigs.txt çıktılarına GEngine/GInstance satırları (primary + extended desen)

**Doğrulama:** python sentez fixture (`tests/sig_shape_fixture.py` — min-x64 PE +
FNamePool + sahte UObject grafı) + gerçek SigFinder/NameArray/PEFile hattını süren
`tests/sig_shape_harness.cpp` (CMake hedefinde değil, başlığında manuel g++ komutu):
World/GEngine/GInstance doğru VA + oy/kanıt özetleri; decoy (Level'siz World)
oylamada eleniyor; 4-esit-aday belirsizlik varyantı temiz red; regresyonlar temiz
(11 profil, AXML e2e); 0 yeni uyarı.

## [0.5.5] — 2026-11-22

### Eklendi — UE sürüm tablosu 5.4+ (yalnızca veri ekleme)

**Neden:** roadmap 2.2 maddesi; derleme içinde Builtins tablosunda UE5.4/5.5 satırları
zaten vardı (ilk sürümden beri) ama README/banner'lar "8 profil / UE5 5.0-5.3" diyordu ve
UE5.6 satırı yoktu.

- `Config::Builtins` tablosuna **UE5.6** eklendi (UE5.3 FUObjectArray/FNamePool modelini
  paylaşır; OffsetProbe çalışma-zamanı doğrulaması + games.ini override hattı aynı)
- README sürüm aralıkları 5.0-5.6'ya güncellendi (TR + EN özet, profil sayısı 11,
  motor düzeni tablosu satırı); `--list-profiles` çıktısı 11 profili listeliyor
- CAPABILITIES 1.4'e UE5.4+ profil notu; roadmap checkbox'ı işaretlendi
- Mimari değişiklik yok: sürüm tespiti marker-tabanlı ("++UE5+Release-5.6.x" otomatik
  parse edilir), layout varsayımları probe ile doğrulanmaya devam eder

**Doğrulama:** derleme temiz; `--list-profiles` → UE4.20…UE5.6 (11 profil).

## [0.5.4] — 2026-11-22

### Eklendi — Hex Düzenleyici: tarayıcı tabanlı GUI (`--serve` entegrasyonu)

**Neden:** `--hex` CLI tam çalışıyordu ama uzaktan/tarayıcıdan kullanılamıyordu; serve
modunun gömülü sayfası yalnızca analiz + canlı hedef sunuyordu. Roadmap 2.1'in son
kısa vade maddesi.

**Serve REST (HttpServer):** `POST /api/hex/open` (dosya YADA canlı pid+module),
`GET /api/hex/view` (hexdump satırları), `GET /api/hex/search` (aob/text/text16/
f32/i32 — HexTool::ParseQuery semantiği aynen), `POST /api/hex/patch`,
`POST /api/hex/save`, `POST /api/hex/close`. Tek mutex-korumalı oturum; hatalar
`{"ok":false,"error":"<Türkçe>"}` + uygun HTTP kodu (mevcut /api/dump deseni).

**Güvenlik/guard'lar:** dosya oturumunda yamalar yalnızca oturum belleğinde — kaynak
dosya asla değişmez (Kaydet ile yamalı kopya); `..` yol reddi, klasör reddi; 256 MB
dosya / 4096 bayt yama / 64 satır / 200 hit sınırları; canlı (Windows) yazma için
open çağrısında açık `write:true` + patch'te `apply:true` ikisi birlikte zorunlu,
aksi halde 403; Linux'ta canlı yollar zarif 400 (`#ifdef _WIN32`, /api/dump deseni).

**Gömülü sayfa:** "Hex Düzenleyici" bölümü — dosya/canlı açma, monospace hex
tablosu, arama (hit'e tıklayınca görünüm adresi gider), yama, kaydet, oturum
kapat; harici bağımlılık yok, mevcut sayfa deseniyle uyumlu.

**Doğrulama:** Linux e2e — sentetik 1 MB dosyada aç/görüntüle/ara/yama/kaydet akışı;
yamalı kopya yalnızca 3 bayt farklı (D→X, U→Y, M→Z @0x12340), kaynak dosya md5
değişmedi; geçersiz adres/hex/yol/klasör → beklenen 400'ler; canlı açma Linux'ta
zarif 400; /health, ana sayfa, /api/processes, /api/dump regresyonları temiz;
`--clean-first` rebuild 0 yeni uyarı (HttpServer.cpp tekil -Wall -Wextra denetimi 0).

## [0.5.3] — 2026-11-22

### Eklendi — APK manifest: gerçek AOSP ağaç modeliyle AXML çözümleme (motor)

**Neden:** `AnalyzeApk` AndroidManifest.xml'i yalnızca APK varlık doğrulaması için
kullanıyordu ("güvenli fallback"); paket adı, sürüm, SDK düzeyi, izinler, başlatıcı
activity ve meta-data raporda hiç yoktu — Android oyunlarında manifest, motor ve
paket parmak izi için birincil kaynak.

**Yeni modül (`src/file/AXml.*` — `dumper::AXml`):**
- AOSP `frameworks/base ResourceTypes.h` ağaç modeli birebir: RES_XML_TYPE chunk
  yürüyüşü, string havuzu (UTF-16 varint + UTF-8 `u16len→u8len` çift varint —
  AOSP `string8At` sırası kaynak koddan doğrulandı), kaynak haritası (0x0180 →
  attribute resource ID), START/END_NAMESPACE kapsam yığını, START/END_ELEMENT
  ağaç yığını (esleşme + EOF dengesi kontrolü), CDATA, RES_NULL/ bilinmeyen
  chunk'ların `size` ile atlanması
- Res_value gösterimi AOSP `print_complex`/`TypedValue.complexToFloat` birebir:
  DIMENSION (mantissa<<8, radix bits 4-7, birim LOW nibble, RADIX_MULTS
  1/2^8..1/2^31), FRACTION (0.5 → "%50"), FLOAT/REFERENCE/ATTRIBUTE/STRING/
  INT_DEC/INT_HEX/INT_BOOLEAN/DYNAMIC_REFERENCE; ham string varsa öncelikli
- Semantik çıkarım: paket, versionCode/versionName, min/target/compile SDK,
  izinler (tekilleştirilmiş), bilesen sayıları, LAUNCHER activity
  (intent-filter MAIN+LAUNCHER), application label/debuggable/extractNativeLibs,
  meta-data listesi; paket/bileşen adlarından Unity/UE motor ipucu (yalnız boş
  alanı doldurur)
- Guard'lar: 64 MB manifest, 100k string, 4096 özellik/element, derinlik 64;
  bozuk manifest tüm analizi durdurmaz (Türkçe hata satırı + rapor devam eder)

**Entegrasyon (`StaticAnalyzer.cpp`):** "APK MANIFEST (AXML agac modeli)" bölümü
APK bilgilerinin arkasına eklenir; parse başarısızlığında `! AXML manifest parse:`
uyarısı yazılır, çıkış kodu değişmez.

**Doğrulama:** Python üretici `DumperPro/tests/axml_manifest_gen.py` (UTF-8 +
UTF-16 havuz, gerçek bit düzeniyle dimension/fraction, non-ASCII string —
u16len≠u8len varint sırası testi, kaynak haritası, bozuk/truncated varyantlar)
→ 4 sentetik APK üzerinde CLI e2e: tüm alanlar beklentiyle esleşiyor, bozuk
manifest "cozumlenemedi" uyarısı + exit 0; g++ -std=c++20 derleme 0 yeni uyarı.
İlk turda yakalanan gerçek hata: DIMENSION/FRACTION bit düzeni yanlıştır
(AOSP'ye göre unit LOW nibble + radix bits 4-7 + çarpanlar 1/2^8..1/2^31;
kaynak koddan düzeltildi ve üretici ile çift yönlü doğrulandı).

## [0.5.2] — 2026-11-21

### Eklendi — Canlı proses seçimi + canlı oyun verisi çıkarma (motor + serve + web)

**Neden:** canlı attach zaten çalışıyordu (`--process/--pid`) ama kullanıcı çalışan
prosesleri keşfedemez, hangi prosesin UE/Unity oyunu olduğunu bilemezdi; serve modu
yalnızca dosya yükleme yapar, canlı hedef seçimi ve tek tık dump yoktu; IL2CPP hattı
yalnızca diskteki dosyalarla çalışır (paketli/şifreli GameAssembly.dll tek dosyada
okunamayan oyunlarda kullanılamazdı).

**CLI (`--list-processes [--deep]` — `core/ProcessReader.cpp` `ListLiveProcesses`):**
- Toolhelp snapshot + proses başına modül snapshot'ı: pid, ad, modül sayısı, attachable
  durumu (`OpenProcess(READ)` testi, korumalı hedefler `[korumali]` etiketli)
- **Hızlı motor ipuçları** (modül/imaj adı heuristikleri, kesinlik sırasıyla):
  `GameAssembly.dll` → **Unity IL2CPP**, `unityplayer.dll` + `mono-*` → **Unity Mono**,
  `unityplayer.dll` → Unity, `UE4Editor/UE5Editor` → **UE Editor**, `UE4.dll/UE5.dll` → UE,
  `*-Win64-Shipping.exe / *-Client.exe / ...` → **UE Game?**
- `--deep`: aday proseslerde ana modül imajı **kademeli 1 MB'lik parçalarla** (tavan 32 MB,
  4 MB'tan küçük exe'ler atlanır, kesin ipucu verilenler hariç) okunur ve
  `++UE4/5+Release-x.y.z` dizesi **bellekte doğrulanır** → "UE 5.1" ipucu
- Tablo çıktısı (ipuçlu prosesler önce) + `--json` ile `DumperPro_Out/processes.json`
  (`{"format":"dumperpro-processes","version":1,...}`)
- Doğrulama: `--list-processes` diğer hedeflerle birleştirilemez, `--deep` yalnız
  `--list-processes` ile geçerli

**Canlı IL2CPP hattı (`--process/--pid + --metadata` — `main.cpp` `RunIl2CppLiveMode`):**
- IL2CPP modülü (`--module` veya otomatik: `gameassembly`/`libil2cpp`/`il2cpp`) prosesin
  **bellekte mapped imajı** olarak okunur
- Yeni `ModuleImage::UnmapToRawFile`: mapped (RVA==offset) imaj, PE section tablosuyla
  **RAW PE dosya düzenine** geri açılır — `Il2CppBinaryMatch::Match` dosya layout'u bekler
- Metadata + binary eşleştirme + DummyDll + rapor: Il2CppDumper hattının tam yeniden
  kullanımı; çıktı klasörü `<oyun>_il2cpp_live_<zaman>/`, `result.json` **status=il2cpp**
- `--json` ile ham PE imajı da diske yazılır (offline yeniden koşum için)

**Serve modu (`--serve` — `net/HttpServer.cpp`):**
- `GET /api/processes[?deep=1]` → canlı proses listesi (aynı JSON şema)
- `POST /api/dump` `{"pid":N,"module":"...","noSdk":bool,"metadata":"..."}` → **self-spawn**:
  DumperPro.exe kendini `--pid N --json --out DumperPro_Out/serve/live_<zaman>_pid<N>` ile
  subprocess olarak yeniden başlatır (CreateProcessA + pipe, 10 dk timeout, stdout/stderr
  yakalama) — UE hattının tamamı tek tıkla çalışır, yanıt `exitCode + log + result.json`
  gömülü döner; Windows dışında zarif 400
- Gömülü sayfada **"Canlı Hedefler"** bölümü: liste (ipuçlu satırlar vurgulu) + "Derin Tara
  (UE sürümü)" + satır başına **Dump** butonu + dump logu ve result.json görüntüleyici
- Arayüz sayfası ilk açılışta listeyi otomatik çeker; 127.0.0.1 bağlaması değişmedi

**Web platformu (`dumperpro-tab` + `parse.ts`):**
- Import sekmesine **"Canlı Hedef Rehberi"** (kopyalanabilir 4 adımlı akış: listele →
  serve ile tek tık → klasik attach → result.json import)
- `result.json` status şemasına **`il2cpp`** kabulü + teal rozet; mode=process/kernel
  rozetleriyle canlı dump'lar web'e taşınır

**Doğrulama:** Linux g++ -std=c++20 ile tüm kaynaklar derlenip linklendi (Win32 yolları
stub; serve endpoint'leri curl ile doğrulandı: processes JSON şeması, deep parametresi,
dump 400 zarif hata, /health, ana sayfada Canlı Hedefler bölümü); `--deep`/kombinasyon
doğrulamaları test edildi. Windows gerçek-makine doğrulaması (canlı proses listesi +
dump) Windows kit turu ile yapılacaktır.

### Eklendi — Pattern Visual Scanner: desen tanımlama + görselleştirme + imza çıkarıcı

**Neden:** web tarafındaki imza taraması yalnızca sabit 6 desenle gidiyor, kullanıcı kendi
desenini yazamıyor, eşleşmeler ham RVA/VA tablosu olarak gösteriliyordu; C++ motorunun
nibble-mask desteği (PatByte 0xF0/0x0F) ve `BuildExtendedSig` imza çıkarıcının web karşılığı yoktu.

**Web pattern motoru (`src/lib/analysis/pattern.ts` — C++ `core/Pattern.{h,cpp}` portu):**
- IDA tarzı ayrıştırma: `48 8B 05 ??` + **nibble kısmi maske** (`4?` hi-nibble, `?8` lo-nibble;
  ayrıçalar `, . _ \x` normalize edilir), token üst sınırı 512, "tamamen joker" reddi
- `findPatternMatches`: ilk literal token `Buffer.indexOf` sabitli tarama (AOB hattıyla aynı hız
  sınıfı, 128 MB tarama penceresi); eşleşme başına off/rva/va/bölüm etiketleri
- `patternStats`: literal/nibble/joker sayımı + **özgüllük** metrikleri — rastgele veride beklenen
  eşleşme aralığı `(1/256)^literal · (1/16)^nibble` → zayıf/orta/iyi/güçlü etiketi
- `extractSignature` (BuildExtendedSig portu): eşleşme çevresinden before/after bağlam ile imza
  üretimi; **maskMode**: "pattern" — desenin joker konumları çıktıda `??` korunur (rel32/imm32
  yeniden konumlanmada hayatta kalır) / "keep" — ham baytlar; hi/lo nibble bayt değeriyle
  somutlaştırılır
- 4 çıktı formatı: **IDA/CE** (`48 8B 05 ?? ...`), **x64dbg** (bayt + mask satırı, nibble bayt
  jokerine düşürülüp not edilir), **C++** (`bytes[] + mask[]` 0xFF/0xF0/0x0F/0x00), **Python**
  (literal `b"..."` veya bytes+mask çifti)

**API (`POST /api/uploads/[id]/pattern`):**
- `action:"scan"` — custom desen tarama (bölüm filtresi + eşleşme üst sınırı; eşleşme başına
  önce/sonra 8 bayt **görsel bağlam** döner)
- `action:"extract"` — ofsetten imza çıkarma (before/after/maskMode parametreleri, RVA/VA/bölüm +
  özgüllük istatistikleriyle)

**UI (Analyzer → "Imza / Pattern" sekmesi — `src/components/pattern-visual.tsx`):**
- Desen girişinde **canlı token önizleme** — renk kodu: emerald=literal, amber=nibble, zinc=joker
  (+ hatalı token anında Türkçe uyarı); bayt/literal/nibble/joker/özgüllük rozetleri
- 8 hazır desen çipi (sabit adaylar + 2 nibble örneği: `4? 8B 05` REX-gevşek, `4? 89 ?? ?? 5?` x64 prolog)
- Tarama sonuçlarında her eşleşme için **görsel bayt şeridi**: bağlam baytları soluk, eşleşme
  bölgesi token tipine göre renkli; "Hex'e git" mevcut hex penceresine atlama (jump) tetikler
- **İmza Çıkarıcı** diyaloğu: önce/sonra bağlam ayarı (anlık yeniden çıkarma) + "jokerleri koru"
  anahtarı + çıkarılan imzanın renkli şeridi + 4 format sekmeli çıktı ve kopyalama
- `bun run lint` temiz

## [0.5.1] — 2026-11-21

### Eklendi — Merkezi veri tipi kayıt sistemi: motor + web (Cheat Engine / ReClass düzeyi)

**Denetim sonucu (neden):** tip "isimleri" vardı (UE→C++ eşleme, IL2CPP
PrimTypeName, save editor GVAS tipleri, codegen tabloları) ama **bayt→değer
yorumlama yoktu**: hex viewer ve tarama yalnızca AOB (byte deseni) destekliyor,
float/double/bit/vec hiçbir yerde okunamıyordu. Merkezi `DataType` kayıt
sistemi eklenerek bütün modüller tek tip setine bağlandı.

**Motor (C++, `src/core/DataType.{h,cpp}` — yeni modül `types`):**
- 18 tip, little-endian: `i8 i16 i32 i64 u8 u16 u32 u64` (+`byte/word/dword/
  qword/short/int/...` alias'ları), `f32/float f64/double`, `bool`, `bit`
  (bayt içi 0..7, LSB), `str` (ASCII, NUL'a kadar), `str16` (UTF-16LE),
  `ptr` (8 B hex), `vec2/vec3/vec4` (float vektör; `fvector`/`frotator`
  alias'lı)
- `Decode()` (bayt→değer + usedBytes + not), `Encode()` (değer→bayt, aralık
  kontrollü; "42"/"0x2A"/"3.14"/"true"/"1 2 3"), `TryTypedQuery()`
  (`f32:3.14`, `i32:1337`, `bool:1`, `str:Hello`, `vec3:1 2 3` sorgu ön ekleri),
  `TypeTable()`; `text:/text16:` ön ekleriyle çakışma korunması
- **HexTool**: `RenderTyped()` — `--hex-type 0x1000:16:float` tipli görünüm
  (VA + ham bayt + [tip] değer satırları; string'lerde NUL tüketicisi adım);
  `--hex-search` artık tipli değer ön eklerini de kabul ediyor (AOB yolu
  korunmuş durumda)
- **MemoryReader**: `ReadI8/I16/I64/F32/F64` + `ReadF32Or/ReadF64Or` tipli
  okuma yardımcıları
- **SDKGenerator `_basics.hpp`**: `FVector/FVector2D/FVector4/FRotator`
  byte-exact float stub'ları eklendi (StructProperty üyeleri artık derlenir)
- **ModuleRegistry**: `types 0.4.3` modülü kayıtlı; `--help` + `--modules`
  güncel
- **Birim testleri**: g++ host derlemesiyle 28/28 PASS (alias'lar, decode
  yuvarlama, str/str16 NUL tüketimi, bit, encode aralık reddi, typed-query
  önekleri, `text:` çakışma koruması); g++ `-fsyntax-only` HexTool/main/SDK
  EXIT 0

**Web (Next.js):**
- **`src/lib/analysis/hex.ts`**: `DataType` birliği + `DATA_TYPE_META` +
  `DATA_TYPE_GROUPS` (gruplu UI listesi) + alias çözümleyici `resolveDataType`
  (C++ tablosuyla birebir), `decodeValue()` (BigInt'i aşan i64/u64 dahil,
  str16 surrogate çiftleri), `encodeValue()` (aralık hataları Türkçe),
  `valueSearch()` (değer→desen→aobSearch, `encoded` desen döner)
- **API**: `POST .../hex` yeni `action:"decode"` (off+type+count+bitIndex →
  değer tablosu) ve `action:"search"` artık `type+value` kabul ediyor;
  `POST .../mem` search aynı şekilde tipli değer arıyor (modül/RVA etiketli)
- **HexTab**: **"Tip yorumla"** paneli (gruplu tip seçici + ofset + adet +
  bit 0-7 → Offset|Baytlar|Değer tablosu; satıra tıkla → hex pencere oraya
  gider) + **"Deger arama"** paneli (tip seçici + değer → eşleşme tablosu +
  `desen: xx xx` rozeti) — mevcut byte-düzenleme ve AOB arama aynen kaldı
- **MemTab**: tipli değer arama satırı (AOB satırıyla yan yana)
- **Dizeler sekmesi**: ASCII/UTF-16 rozetleri (`A`/`W`) — `kind` alanı artık
  görünür
- **structs.ts**: SSE kanıtlı tip netleştirme — `movss/addss→float`,
  `movsd/comisd→double` (eskiden movsd 16 B paketlenmiş sanılırdı); alan
  tipleri artık `float`/`double` olabiliyor
- **savegame.ts**: işaretsiz yazım düzeltmesi — `uint32/uint64/uint16` kendi
  `u32/u64/u16` yazıcılarından geçer (eski `i32/i64` daraltması büyük
  değerleri bozuyordu)
- **agent-browser E2E**: test dosyası (1337/i32 + 3.14/f32 + "Hello World!"/str
  + bit3 + vec3 1.5 2.5 3.5 + "Selam"/str16 + 0x7FF6A1B2C3D4/ptr) ile API ve
  UI uçtan uca PASS; mobilde yatay taşma yok; `bun run lint` temiz

## [0.5.0] — 2026-11-21

### Eklendi — Motor→Web köprüsü: `functions.json` + `result.json` + "DumperPro İçe Aktar" sekmesi

**Motor (C++, v0.5.0):**
- **Yeni modül `src/dump/ResultExport.{h,cpp}`**:
  - `functions.json` — GObjects üzerinden **tüm UClass UFunction listesi**: `cls`,
    `pkg` (en üst Outer), `name`, `rva` (modül içindeyken), `va`/`ufunction`/`native`,
    `paramsSize`, `flags`, tam **params** dizisi (name/type/offset/size/flags/target)
    + opsiyonel `ret`; adres/offset alanları hex-string sözleşmesiyle
    (`"0x..."` — web parser `parseInt(x,16)` ile okur); `--json` bayrağından
    **bağımsız** her tam çalışmada yazılır
  - `result.json` — sürümlü manifest: `format`/`version`/`tool`/`generated`/
    `target{mode,detail}`/`game`/`ue`/`module{name,base,size}`/`status(full|names-only)`/
    `counts`/`artifacts[]`; GObjects bulunamazsa **names-only** kısmi yolunda da yazılır
- main.cpp hook'ları (`FillRunMode`) + `--help` metni güncellendi; build.bat
  `..\src\dump\*.cpp` wildcard'ı yeni modülü otomatik kapsar
- Doğrulama: g++ tam regresyon EXIT 0; yazar birim testi (şema + JSON escape +
  hex genişlik + `native:0x0` BP-only durumu) `python json` ile PASS

**Web (Next.js):**
- **Prisma `DumperProImport` modeli** (normalize edilmiş names/objects/functions
  JSON'u + meta + sayımlar) — eklemeli `db:push`
- **API**: `POST /api/dumperpro/import` (çoklu dosya + .zip demeti; JSON'lar +
  Names.txt/Objects.txt/funcs.txt tolerant metin parser'ları), `GET imports`
  (liste), `GET imports/[id]` (meta|names|functions|objects — **sunucu taraflı
  arama/sayfalama**, ayrık sınıf listesi), `DELETE` (kayıt + storage dizini),
  `GET imports/[id]/codegen` (cpp/csharp/python/rust/typescript/java/lua/json)
- **`src/lib/dumperpro/`**: `parse.ts` (motor JSON şemaları + metin yedekleri +
  zip çıkarımı yeniden kullanımı), `codegen.ts` (fonksiyon başına
  `// RVA 0x.. VA 0x.. UFunction 0x..` yorumlu üretim)
- **3. üst sekme "DumperPro"**: sürükle-bırak içe aktarma, kayıt listesi
  (Aç/Codegen/Sil), gezgin: meta kartları + alt sekmeler (Fonksiyonlar tablosu +
  detay diyaloğu + **semantik kategori etiketleri**, GNames arama/tarama,
  Nesneler, Kod Üret) — kart p-6/gap-6, ScrollArea, mobil uyumlu
- **agent-browser E2E PASS**: içe aktarma → gezgin → arama → detay diyaloğu →
  codegen çıktısı → silme; konsol hatasız; sticky footer (kısa içerikte gap 0)
  ve mobilde yatay taşma yok; `bun run lint` temiz

## [0.4.2] — 2026-11-20

### Doğrulandı — Windows kit gerçek makinede uçtan uca (VS 2026 + 4 PASS / 0 FAIL)
- **Ortam**: Windows + VS 2026 Community (MSVC Toolset 14.52.37025), klasör
  adında **parantez** olan yerleşim (`...UnrealDumperX_src (4)\...`)
- `build.bat` → **DumperPro.exe** derlendi; `get-leechcore.ps1` →
  leechcore.dll v5.19 yerleşti; `test-device.bat` → **4 PASS / 0 FAIL**
- TEST 1'i PASS yapan hat: LcCreate (`file://` 16 MB sentetik dump) → LcRead
  tam tarama → `DMPPRO-TEST-SIG!` + `++UE5+Release-5.1.1` marker tespiti —
  yani Windows'ta cihaz hattı + imza motoru birebir çalışıyor
- TEST 4'te `--file` çıkış kodu 0 (PE temiz parse; script 0/4/5'i kabul eder)
- 4 tur gerçek-makine hata döngüsü kapanmış oldu: ① kaynak MSVC uyumluluğu
  (0.4.1), ② build.bat cmd parse, ③ BinFold `<array>`, ④ test-device.bat
  parantezli yol + blok-içi `%ERRORLEVEL%`

### Eklendi — Windows derleme: VS 2026 desteği (2. tur, gerçek-makine)
- **build.bat VS 2026 (v18) tanıma**: "x64 Native Tools Command Prompt for VS
  2026" penceresi birebir desteklenir; normal cmd/çift-tık'tan çalıştırmada
  script VS'yi otomatik bulur — **vswhere.exe** (VC.Tools.x86.x64 workload
  filtresiyle) + bilinen kurulum yolları (`...\Microsoft Visual Studio\18\
  {Community,Professional,Enterprise,BuildTools}` VS 2026, `\2022\...`,
  `\2019\...` yedek) → bulunan kurulumda `vcvarsall.bat x64` çağrılır
- **/MP paralel derleme**: tüm .cpp'ler tek cl çağrısında çok çekirdekte
  derlenir (~50 TU'da belirgin hızlanma); /utf-8, /std:c++20, /O2, /W3,
  /D_CRT_SECURE_NO_WARNINGS korunur
- windows/README.md VS 2026 ön koşul + derleme + sorun giderme bölümleriyle
  güncellendi (kit artık v0.4.2 durumuna karşılık gelir)
- *Not:* MSVC kaynak düzeltmeleri (kPage/bswap/io.h/C4244) ilk turda yapıldı —
  bkz. [0.4.1]; bu sürüm Windows test kitinin VS 2026'ya göre yenilenmesidir

### Düzeltildi — build.bat v0.4.2.1: "Baslat was unexpected at this time"
- İlk 0.4.2 scriptinde `if errorlevel 1 ( ... )` bloğu **içindeki** echo
  metinlerinde kaçışsız parantez vardı (`echo 1) Baslat ...`); cmd.exe blok
  tarayıcısı `)` ile bloğu erken kapatıp `Baslat` token'ında parse hatası
  veriyordu — script daha derleme aşamasına gelmeden ölüyordu
- **Yapısal çözüm**: büyük if-blok'ları `goto` akışına çevrildi, blok içi echo
  metinlerinden parantezler tamamen kaldırıldı; dosya CRLF satır sonlarına
  çevrildi; açılışta `build.bat v0.4.2.1` sürüm satırı basılır (doğru kopyanın
  doğrulaması için)
- **Daha sağlam VS tespiti**: vswhere bulunamazsa/boş dönerse bilinen yollar
  hem `\18\` (VS 2026) hem `\2026\` hem `\2022\` hem `\2019 (x86)\`
  dallarında denenir; cl.exe yine bulunamazsa vswhere tanı günlüğü + beklenen
  kurulum yolları ekrana yazılır (uzaktan hata ayıklama için)

### Düzeltildi — test-device.bat: parantezli klasör yolları (4. tur)
- **`\UnrealDumperX\windows\leechcore.dll was unexpected at this time.`**:
  `if defined LCDLL ( echo ... %LCDLL% ... )` bloğunda `%LCDLL%` parse
  zamanında genişletiliyordu; klasör adındaki `(4)` parantezleri (`UnrealDumperX_src (4)`)
  bloğu erken kapatıp kalan yolu "unexpected" token yapıyordu — build.bat
  v0.4.2.1'de çözülen sınıfın aynısı, bu kez başka dosyada
- **Yapısal çözüm**: `%LCDLL%` echo'su tek satırlık `if`'e taşındı (blok yok =
  parantezli yol güvenli); TEST 4 PE alt testi `goto` akışına çevrildi —
  aynı turda ikinci bir gizli bug da düzeltildi: blok içinde
  `%ERRORLEVEL%` genişletilmesi **parse anındaki** (exe çalışmadan önceki)
  değeri okuyordu, çıkış kodu yanlış raporlanıyordu
- `EnableDelayedExpansion` bilinçli olarak **kullanılmadı**: fixture üretim
  satırındaki `DMPPRO-TEST-SIG!` imzasının `!` karakteri delayed expansion'da
  bozulurdu; goto-akışı + bloksuz echo kuralı yeterli
- Kullanıcı çıktısından iki doğrulama: `get-leechcore.ps1` leechcore.dll'i
  yerleştirdi; DumperPro.exe ön kontrolü sessiz geçti → **MSVC derleme
  başarılı** (BinFold yaması gerçek makinede doğrulandı)

### Düzeltildi — BinFold.cpp C2027 (VS 2026 gerçek-makine 3. tur)
- **`std::array<u8,16>` tanımsız tür**: BinFold.cpp `Guid` için `std::array`
  kullanıyordu ama `<array>` include edilmemişti — MSVC STL'de `<utility>`
  `std::array`'i yalnız **ileri-deklare** eder (g++'ta transitive include
  geldiği için Linux'ta görünmüyordu; tüm hatalar C2027/C2079/C2109/C2676
  kaskadesi tek kökten çıktı)
- **framework.h'e `<array>` + `<utility>` eklendi** (tüm modüllerde aynı sınıf
  tuzakları önlendi) + BinFold.cpp'ye doğrudan `<array>`/`<utility>` include'ları
- g++ regresyon derlemesi + framework.h probe (std::array completeness) +
  `--bindiff` / `--modules` smoke testleri temiz

## [0.4.1] — 2026-11-20

### Eklendi — Web platformu: kod üretimi + semantik zenginleştirme
- **Opcode önizleme**: codegen çıktısında her fonksiyonun ilk 24 baytı dosyadan
  okunur (RVA→file offset bölüm eşlemesi, `pe.ts:rvaToFileOffset`); tüm dillerde
  `// opcodes @RVA` yorum satırı + JSON türünde `fileOffset`/`opcodes` alanları;
  struct'larda `vftable OFF` notasyonu; 315 fonksiyondan 312'sinde opcode
  çözüldü (gerçek PE ile doğrulandı)
- **Semantik sözlük genişletme**: ~650 → **2720 anahtar kelime**, **23 kategori**
  (Karakter/Sağlık, Silah/Hasar, Envanter, Ekonomi, XP/İlerleme, Konum/XYZ,
  Fizik, Araç, Model/Skin, Animasyon, Grafik, Kamera, Hava/Çevre/gün-döngüsü,
  Ses, HUD, Ağ, Kayıt, Girdi, AI, Zaman, Debug, AntiHile, Bellek/allocator) —
  her kategori için Türkçe açıklama: *ne iş yapıyor / ne hesaplıyor / nereye
  yazıyor* + `hints {action, computation, target}`; head-noun skorlama
- **Yeni kod vurgulayıcı** (`codegen-highlight.ts`): yorum/hex/dize farkında
  tokenizer — meta satırları soluk italik, hex amber; semantik panelinde kategori
  rozeti + açıklama kartları

### Eklendi — Savegame canlı editor-writer (Unreal/Epic/Steam)
- **Canlı yazma modu** (`PUT .../savegame` body `live:true`): otomatik yedek
  (`storage/uploads/backups/<id>__<ad>.bak-zaman`) → orijinal dosyaya in-place
  yazma → diskten yeniden okuyup re-parse doğrulama (`verifyEdits`) → hata
  durumunda yedekten **otomatik geri yükleme**; tümü-ya-da-hiçbiri (422'de
  orijinal dokunulmadan kalır)
- **Şifreli akış korunur**: AES-256-ECB/CBC + PKCS7, aynı cipher/mod ile
  yeniden şifrelenip yazılır (test: ECB canlı yazma ✓); **Steam VDF** için de
  aynı canlı mod
- **UI**: "Canlı Yaz (orijinal dosyayı güncelle)" anahtarı + onay diyaloğu +
  yedek/doğrulama/uygulanan-değişiklik paneli (`eski → yeni`)

### Düzeltildi — Windows/MSVC (1a gerçek-makine testi, ilk tur)
- **LeechReader.cpp C2065 `kPage`**: Windows dalında `kPage` yalnız `Read()`
  gövdesinde yereldi; `readPageShim()` artık kendi 4K sabitini taşıyor (hata
  yalnız gerçek MSVC derlemesinde görünüyordu — g++ yalnız Linux dalını derler)
- **MachO.cpp C3861 `__builtin_bswap32/64`**: tasinabilir `Bswap32/Bswap64`
  sarmalayıcıları — MSVC: `_byteswap_ulong/_byteswap_uint64` (intrin.h),
  GCC/Clang: builtin
- **Logger.cpp C3861 `_isatty`**: Windows dalına `<io.h>` include eklendi
- **main.cpp C4244**: `targetMod.size = (u32)scanSize` açık cast
  (`kDeviceScanCap` 512 MiB, u32'ye güvenli)
- **build.bat**: `/D_CRT_SECURE_NO_WARNINGS` (strncpy C4996 gürültüsünü kısar)
- g++ regresyon derlemesi + `--modules` / `--bindiff` smoke testleri temiz

## [0.4.0] — 2026-11-20

### Eklendi — Modül sistemi (2-B)
- **ModuleRegistry** (`src/core/ModuleRegistry.{h,cpp}`): motor geneli merkezi modül
  kayıt sistemi — `EngineModule{name, version, description}` + idempotent
  `Register()` + deterministik `RegisterBuiltins()`; mevcut 9 modül (core, sig,
  ue, il2cpp, file, dump, hex, net, config @ 0.3.0) artık registry'de listelenir
- **`--modules` CLI bayrağı**: hizalı NAME|VERSION|DESCRIPTION tablosu yazdırır

### Eklendi — binfold modülü (2-A)
- **`src/binfold/`** — [trumank/binfold](https://github.com/trumank/binfold) (MIT)
  çekirdek algoritmalarının sıfır bağımlılık C++20 portu: RFC 4122 v5 GUID
  (inline SHA-1), WARP fonksiyon GUID'i (64-byte blok digest'leri, adres sıralı),
  x86 stateless maskeleme (E8/E9 rel32 + EB rel8), PE `.pdata` / ELF `STT_FUNC`
  fonksiyon keşfi + E8 sweep fallback, child/parent-call kısıt hash'leri ve
  iteratif fix-point eşleştirici
- **`--bindiff <a> <b>` / `--bindiff-json`**: iki binary arası fonksiyon
  eşleştirme + benzerlik yüzdesi (fonksiyon gövdesi + CDC byte benzerliği)
- Gerçek 11 MB oyun ELF'i üzerinde doğrulandı: 1393/1393 eşleşme, yamalı
  bölgeler doğru raporlandı

### Eklendi — Entegrasyon araştırması (7 repo)
- `docs/module-integration.md`: binfold, patternsleuth, UE5CEDumper, RE-UE4SS,
  CUE4Parse, FModel, REFramework analiz matrisi (lisans uyarıları + öncelikli
  port yol haritası; FModel GPL — kod kopyalama yok, temiz oda referansı)
- `docs/modules.md`: modül sistemi mimarisi + yeni modül ekleme rehberi (TR)
- `DumperPro/windows/` — Windows gerçek-makine test kiti: `build.bat` (MSVC),
  `get-leechcore.ps1` (MemProcFS v5.19, canlı doğrulanmış indirme),
  `test-device.bat` (4-testli PASS/FAIL baterisi), Türkçe README

### Eklendi — 1b gerçek oyun dumpı doğrulaması
- Gerçek Unity IL2CPP oyunu (LINE CTF 2023 "jumpit", metadata v27, 13.6 MB):
  CLI uçtan uca — 2.682 tip, 16.542 metot, %91.1 adres çözümü, 47k satır SDK
  (`research/dumps/TEST_REPORT.md`)

### Düzeltildi
- **LeechReader Linux çökmesi**: çift `dlerror()` çağrısı ikinci dönüşte NULL
  verip `std::string(nullptr)` ile terminate ediyordu (kütüphane eksikken
  exit 134); tek çağrıya sabitlendi
- **binfold PE `RvaToOff` sentinel taşması**: `0xFFFFFFFF` sentinel'in u64
  genişlemede `size - off` underflow'u tetiklemesi → `ValidOff()` kontrolü

## [0.3.1] — 2026-11-20

### Eklendi — CLI (1a/1b gerçek-dünya testleri)
- **Windows LeechCore test kiti (1a)**: `scripts/windows/1a-device-test.ps1` (T1–T4
  otomatik bateri: file:// salt-okunur, write=1, zarif-hata, opsiyonel FPGA),
  `scripts/windows/1a-leech-harness.cpp` (LcWrite round-trip + hizasız okuma/yazma
  doğrulaması), `docs/1A-WINDOWS-DEVICE-TEST.md` (adım adım Türkçe rehber)
- **1b canlı SDK scripti**: `scripts/windows/1b-live-dump.ps1` — gerçek UE5
  sürecinde GNames+GObjects+SDK üretimi ve çıktı denetimi
- **paMax-uyarlanabilir cihaz tarama penceresi**: `IMemoryReader::MaxAddress()`
  eklendi; `--device` modunda pencere cihazın raporladığı maksimum fiziksel
  adrese kısıtlanır (üst kap 512 MiB; paMax yoksa eski 64 MiB). UE5 shipping
  modül dump'ları (>64 MiB) artık tam taranır; 16 MB dosya cihazında
  "chunk unreadable" uyarıları 0'a düştü
- **Kısmi çıktı**: GObjects bulunamazsa bile GNames çözüldüyse `Names.txt` +
  `names.json` + signature dosyaları yazılır ve canlı-süreç yönlendirmesi verilir
  (eski davranış: hiçbir çıktı yok)
- **1b test raporu**: `docs/1B-UE5-SDK-TEST.md` — gerçek UE5.1 oyunu (The
  Document Demon, itch.io'dan otomatik indirildi) üzerinde uçtan uca test,
  Fling (UE4 paylaşılan build) karşılaştırması, soğuk-görüntü sınırları

### Düzeltildi — 1b'de yakalanan gerçek hatalar
- **SigFinder→parser kablolaması**: `FindGNames`/`FindGObjects` bulunan adayı
  offsets yapısına yazmıyordu; `NameArray/ObjectArray::TryInit` "unresolved"
  hatası veriyordu (yalnızca games.ini ile adres verilirse çalışıyordu).
  Artık çözülen VA `off.GNamesVA`/`off.GObjectsVA`'ya otomatik yazılır
- **FNamePool yanlış-pozitif doğrulaması**: soğuk exe'de sıfır-dolgulu .data
  bölgesi 62.207 çöp "isim" üretti. Düzeltmeler: (1) "None" çapası — FName
  index 0 her zaman `"None"`'dur, ilk giriş buna uymayan aday reddedilir;
  (2) `strictWide` — probe modunda wide (UTF-16) girişler de yazdırılabilirlik
  kontrolüne girer; (3) çünkü gerçek havuz runtime verisidir, soğuk dosyada
  geçen her aday tanım gereği yanlış pozitiftir ve artık dürüstçe reddedilir

### Doğrulandı
- Linux'ta gerçek LeechCore (ufrisk master kaynaktan `leechcore.so`) ile uçtan
  uca canlı test: dlopen/LcCreate/LcRead/LcWrite round-trip/hizasız I/O/paMax
  koruması — ALL-PASS (`DumperPro/docs/LEECH.md` §9.3)

## [0.3.0] — 2026-11-20

### Eklendi — Web platformu
- **Çoklu worker analiz kuyruğu** (`src/lib/analysis/queue.ts` + `workerEntry.ts`):
  - `node:worker_threads` tabanlı paralel analiz havuzu — `ANALYSIS_WORKERS` env değişkeni ile iş parçacığı sayısı (varsayılan `min(2, cpu)`, üst sınır 4)
  - Kuyruk pump mantığı: havuz boşaldıkça sıradaki iş otomatik başlar; her iş kendi worker thread'inde izole çalışır
  - İlerleme akışı worker'dan `postMessage` ile ana sürece taşınır → `/api/uploads/[id]/progress` aynen çalışır
  - Worker paketi yoksa otomatik süreç-içi yedeğe düşer (geri uyumlu)
  - `bun run worker:build` ile `storage/bin/analysis-worker.js` paketi üretilir
- **Kod Üretici (Codegen)** — çıkarılan verileri seçilen programlama dilinde gösterim:
  - 8 dil: C++, C#, Python, Rust, TypeScript, Java, Lua, JSON
  - 5 tür: fonksiyonlar, structlar, enumlar, dizeler, hepsi
  - Her fonksiyon/struct için RVA / VA / offset / boyut / bölüm + **AOB desen üretimi** (rel32/imm32 alanları `??` jokerli)
  - Dumper-7 stili `[Address(RVA, Offset, VA)]` attribute'ları (C#), VA hesabı `imageBase + RVA`
  - `POST /api/uploads/[id]/codegen` + UI "Kod Üretici" sekmesi (dil/tür seçici, canlı yeniden üretim)
- **Semantik açıklama motoru** (`semantics.ts` + `POST /api/uploads/[id]/explain`):
  - Sözlük tabanlı kategori sınıflandırma: karakter/sağlık, silah, para/envanter, konum/koordinat, fizik, görsel/skin, ağ vb.
  - `explainFunction/Field/Struct/Enum/String/Name` — kategori + güven skoru + Türkçe özet
  - Opsiyonel AI derinleştirme (`useAi: true`) — backend'de çalışır, istemciye sızmaz
- **Save Editor (canlı-online-editor-writer)** — Unreal/Epic/Steam save dosyaları:
  - GVAS (.sav) tam parse + serialize: header, custom version'lar, tagged property ağacı (Float/Int/Bool/Byte/Enum/Str/Name/Struct/Array/Set/Map/SoftObject)
  - Düzenleme: path tabanlı (`Health`, `Position.X`, `Inventory[1].Name`) — düzenlenmiş kopya ayrı dosyada tutulur, orijinal korunur
  - **Şifreli save desteği**: AES-256-ECB / AES-256-CBC (anahtar + IV ile çözümleme, PKCS7 tespiti); şifreli dosya anahtar girdisiyle açılır
  - Steam VDF desteği: parse + edit + serialize (`vdf.ts`)
  - `GET/PUT /api/uploads/[id]/savegame` + `GET /api/uploads/[id]/savegame/download` + UI "Save Editor" sekmesi
- **Otomatik eşleştirme ve yeniden analiz**:
  - `global-metadata.dat` ↔ `GameAssembly/libil2cpp` (IL2CPP: dump.cs + script.json üretimi)
  - `*.memmap/*.map` ↔ ham bellek dump (LeechCore memmap semantiği, 24 saat pencere)
  - `*.pdb` ↔ adına uyan PE (sem bolme: `ROB RUN.pdb` ↔ `ROB RUN.exe`)
  - Ters yön eşleştirme: metadata/memmap/pdb sonradan gelirse önceki yükleme otomatik yeniden analiz edilir
- **VDEX/OAT gömülü DEX çıkarıcı** (`vdex.ts`): ART konteynerlerinden DEX'leri ayırır, her DEX ayrı çocuk yükleme olarak analize girer

### Eklendi — Araçlar ve altyapı
- `scripts/make-samples.ts`: sentetik test materyali üretici (metadata, GameAssembly, minidump, pak, utoc, uasset, macho, memmap)
- `scripts/inspect-*.ts`, `verify-*.ts`: inceleme/doğrulama yardımcıları

### Düzeltildi
- AOB aramasında ilk-offset eşleşmesinde sonsuz döngü → döngü ilerlemesi yeniden yazıldı
- AOB eşleşmelerinde VA her zaman `undefined` kalıyordu → `imageBase` parametresi ile `imageBase + RVA` hesabı
- memmap eşleştirme zinciri kopuyordu: `analyzeBuffer` koşulu gevşetildi + 24 saatlik geriye dönük memmap araması eklendi

### Güvenlik
- GitHub'a ilk yayın öncesi git geçmişi sıfırlandı (squash): `.env` (veritabanı gizli anahtarı) eski geçmişte kalmasın diye
- `.env`, `db/`, `storage/` (yüklenen binary'ler), vendored üçüncü taraf ağaçları repoya alınmadı; `.gitignore` kapsamı genişletildi
- Remote URL'den token temizleme prosedürü eklendi

### Belgeler
- `docs/MEMPROCFS_LEECHCORE.md` — device/canlı bellek entegrasyon araştırması
- `docs/IL2CPP_BINARY.md` — metadata sürümleri, relocation
- `docs/SAVEGAME.md` — GVAS formatı, şifreli save
- `docs/GAMEFILES.md`, `docs/CODEGEN.md`, `docs/WEB_PLATFORM.md`
- `DumperPro/docs/LEECH.md` — `--device` kullanımı

## [0.2.1] — 2026-11-19

### Eklendi — C++ motoru (DumperPro)
- LeechCore okuma backend'i (`core/LeechReader`) + `--device` bayrağı uçtan uca (fpga / `file://dump.bin` / `dump://x.dmp`)
- Cihaz modunda PE'siz UE sürüm tespiti (`DetectFromRawStrings` — `++UE5+Release-X.Y` işaretleyici oylaması)
- UE5.4/UE5.5 gömülü profiller (toplam 10 profil) + `games.ini` fingerprint örneği

### Eklendi — Web platformu
- MemProcFS / LeechCore çıkarıcıları: raw + memmap eşleşmesi sonrası otomatik "available"
- 6 çıkarıcı matrisi (Dumper-7, DumperPro, Il2CppDumper, UnrealCEDumper, MemProcFS, LeechCore) + Ortak Veriler kesişim tablosu

## [0.2.0] — 2026-11-18

### Eklendi
- C++ motor: 10 modül (core/sig/ue/il2cpp/file/dump/hex/net/config/utils)
- UE4.20–4.27 / UE5.0–5.3 ObjectArray+NameArray otomatik tespiti, offset probe
- IL2CPP metadata v16–31, ELF RELA, DummyDll; SDK üretici (`<Pkg>_classes.h/_structs.h/_enums.h`)
- Hex aracı: hex/kod/ikili görünümler, AOB arama, patch, undo, save; `--serve` gömülü HTTP sunucu
- Web: 15 sekmeli ikili inceleyici, yükleme/klasör ağacı, rapor üretimi
