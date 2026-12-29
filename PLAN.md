# Byteback — Kapsamlı Denetim, Rakip Analizi ve v1.1–v2.0 Geliştirme Planı

> **v2.1.0 Güncel Denetim ve Düzeltme Kayıt Defteri:** Dalga 0–7 kapsamlı mühendislik denetimi, gerçek on-disk standartlara geçiş, OpenSuperClone-sınıfı donanım G/Ç, BGC 2.0 / ACR 2.0, 50M-dosya ölçeklenmesi, modüler Qt 6.8.3 mimarisi ve `byteback-vault-agent` ayrıntıları için [docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md](docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md) dosyasına bakın.

Motor, facade, Qt arayüzü, paketleme, CI ve belgelerin uçtan uca düşmanca (adversarial) ve kod düzeyinde doğrulanan denetiminden çıkan bulguları; kritik motor/güvenlik düzeltmeleri → motor algoritma ve performans yükseltmesi (Faz P) → rakip paritesi (Faz D/E/F) → sağlamlık ve modern arayüz yenilemesi (Faz G/U) → belge/CI düzeni (Faz H) → tam doğrulama ve tek `v1.1.0` yayını (Faz I) sırasıyla, dosya ve test düzeyinde uygulanabilir bir plana dönüştürür.

## 0. Yöntem, kapsam, kararlar

- **Yöntem:** Üç düşmanca denetim personası + tam motor/shell/UI/CI/belge kod taraması; her bulgu `dosya:satır` veya komut çıktısıyla doğrulandı.
- **İncelenen:** `engine/` (~34k LOC, 15 çekirdek modül, 79 test dosyası, 1052 test), `shell/` (13 QML + 2 JS + 20 C++ dosya, 21 ctest), `installer/`, `scripts/`, `.github/workflows/`, `docs/` ve `wiki/`.
- **Kapsam dışı:** macOS, fiziksel USB saha testi (kullanıcı); mobil, NAS/SSH, önyüklenebilir medya, Recovery Vault, shredder/temizlik (ürün).
- **Kararlar (kullanıcı):**
  - K1 Yetki: **her açılışta yönetici** (`requireAdministrator`).
  - K2 Dil: **Türkçe + İngilizce** (eksiksiz, iki dilde düz-dil kapısı).
  - K3 Yayın: **tek `v1.1.0`** (ara hotfix yok).
  - K4 Kapsam: **Faz A–I + Faz P (motor performans/algoritma) + Faz U (modern arayüz)** v1.1'e dahil. Kod imzası: imzasız.
- **Önemli kapsam düzeltmesi (Storage Spaces):** Motor içinde Storage Spaces için yalnızca 8 baytlık `SPACEDB ` imza tespiti vardır (`ldm_parser.cpp:111`, `scan_coordinator.cpp:465`); tam havuz/slab birleştirme yoktur. E3 kapsamı gerçekçi biçimde LVM2 + LDM birleştirme ve Storage Spaces tespit uyarısı olarak tanımlanır.

## 1. Mevcut durum özeti (Denetim başlangıcı — 2026-12-12)

| Katman | Durum |
|---|---|
| Motor | Geniş FS desteği (NTFS/FAT/exFAT/ext4/XFS/HFS+/APFS/ReFS/Btrfs/ISO/UDF), 150+ imza, BGC, RAID 0/1/5/6/10/JBOD/1E, LVM/LDM, BitLocker/LUKS1, RAW/E01/VHD/VHDX/VMDK/VDI/QCOW2/DMG, VSS/USN, imaging, audit chain, dedup. **Denetimde 8 kritik/yüksek motor hatası ve büyük performans darboğazları (AES-XTS anahtar genişletme, carver ölü imzaları/checkpoint kilidi, O(D×L) overlap, 32-bit FAT32 taşması) saptandı.** |
| Facade | Tarama (`_ex`, `bb_scan_open`), sayfalı sorgu (`_ex`, kategori sayıları), önizleme, kurtarma (`_ex`, iptal), kilit açma (`_at`), uzman (bölüm, kayıp bölüm, SMART, içerik araması, imaj, RAID `_ex`, `bb_read_file_range`). Eksikler: ham disk hex/arama/entropi, RAID aday önizleme, imaj kötü sektör/SHA-256/resume kontrolü, kurtarma MD5/SHA-256, vaka meta, LVM/LDM birleştirme, `bb_scan_open` şifreli oturum. |
| Qt shell | Faz A/B/C/G2/G3 ve kısmi D/E1/E2/F1/F4/F5 çalışma ağacında. **Eksikler:** modern görsel hiyerarşi/bileşenler, dar pencere duyarlılığı, tema anahtarı, GUI bloklayan W2 çağrıları, `ScanningPage` Paused başlık hatası, `openSession` yol doğrulama/hata gösterimi, `selectAllMatching` sahte dosya adları, ~20 çevrilmemiş metin, W16 içerik aramasından kurtarma. |
| Dağıtım & CI | Korumalı `%ProgramFiles%\Byteback` NSIS + ACL + portable ZIP; ASan/UBSan + fuzz iş akışları eklendi. Eksikler: `fuzz.yml` korpus dizini, `release-windows.yml` varsayılan sürüm (`1.0.0`→`1.1.0`), `build.yml` manifest/fiziksel okuma kontrolü, belgelerde oturum kalıcılığı gizlilik güncellemesi. |

## 2. Kanıtlı Bulgular

### CRITICAL (Motor, Güvenlik ve Veri Bütünlüğü)

- **C1–C5 (önceki denetim):** A1–A8 ve B1–B5 ile büyük ölçüde kapatıldı. Kalan açıklar: yetkisiz başlangıç ve eksik imza dosyası için GUI uyarı şeridi; `fuzz.yml` korpus dizini; push/CI doğrulaması.
- **C6 — Sessiz veri kaybı / sahte `BB_RECOVER_OK`** (`recovery/recovery_engine.cpp:229-236, 432-445, 514-524`): `outFile.write()`/`close()` sonrasında `.good()`/`.fail()` denetlenmiyor; disk dolarsa kesik dosya `BB_RECOVER_OK` döner.
- **C7 — ~145+ imza carver'da ölü + derin tarama checkpoint/resume kilidi** (`carver/signature_engine.cpp:186-227, 1192-1260`): Footer'sız ve yapısal ayrıştırıcısız imzalar (`signatures-extended.json` + `signatures-supplement.json` 60/61 dahil) `actualSize >= unboundedSize` koşuluyla %100 düşürülüyor ve `activeCarves` içinde kalarak `safeSector` checkpoint'ini sektör 0'a kilitliyor + 1 MiB geriye rastgele okuma fırtınası yaratıyor.
- **C8 — Güvenilmeyen MP4'te sonsuz döngü ve yığın taşması** (`recovery/preview_reader.cpp:277, 324-325`): Yönetici süreçte `parseSpsDimensions` `cycles == 0xFFFFFFFF` ile `uint32_t` sarıp sonsuz döngüye girer; `extractMp4CoverImage` özyineleme derinlik sınırsız.
- **C9 — 32-bit FAT32 sektör ofset taşması (>4 GiB bozuk)** (`fs/fat_parser.cpp:576-581, 611`): `uint32_t fatSector * bps` 4 GiB üstü bölümlerde taşar.
- **C10 — Stack overread ve UB kaydırma** (`io/disk_reader_win.cpp:65-83`; `fs/partition_scanner.cpp:92-95, 503-504`): `STORAGE_DEVICE_DESCRIPTOR` ofsetleri sınır denetimsiz; `1024ull << (logBlk & 0xFFFF)` UB + ext4 buffer uzunluk kontrolü `1026` yerine `1082` olmalı.
- **C11 — İmaj bitiş veri yarışı ve TOCTOU** (`api/api_expert.cpp:223, 255-267`; `imager/disk_imager.cpp:546-578`): `onProgress` önce `cb` çağırıp sonra `md5`/`state` yazıyor; `canonicalDest` yerine ham `dest_path` geçiliyor; bisect döngüsü iptali yoksayıyor; `badSectorReads_` yeni çalışmada sıfırlanmıyor.
- **C12 — NTFS sıkıştırılmış kurtarma ve okuma hataları** (`recovery_engine.cpp:284, 343-352`; `preview_reader.cpp:483-500`; `content_search.cpp:206`): Sabit `cuBytes=65536` (`16 * clusterSize` olmalı), okuma hatasında ofset kayması, sparse ilk run'da `firstRun` bug'ı, içerik aramasında `startByteOffset` yoksayılması.
- **C13 — Sanal disk imajları 64 MiB RAM sınırı** (`io/vhd_source.cpp:1419-1440`): Gerçek boyutlu VHD/VHDX/VMDK/VDI/QCOW2/DMG imajları 64 MiB üstünde reddediliyor; dinamik/sabit RAW-benzeri VHD/VHDX blok tabanlı akışlı okuma gerekir (diğer formatlar için açık üst sınır mesajı).

### WARNING (Shell, UX ve Performans)

- **W1–W16 (önceki):** W1 (kısmen — `PreviewPane.qml:53` hâlâ non-image için önizleme istiyor), W2 (`detectEncryption`, `startScan`, `openSession`, `hexPage`, `verifyActivityLog`, `exportResultsCsv`, `writeReport`, `selectAllMatching` hâlâ GUI thread'de), W16 (`ExpertResultsPage.qml` içerik eşleşmelerinden seç/kurtar yok).
- **W17 — `ScanningPage.qml:14-18` Paused başlık bug'ı:** `page.active` `Paused`'u kapsadığı için `"Search paused"` dalı erişilemez.
- **W18 — Faz D eksikleri:** `openSession` path traversal kontrolsüz, hata banner'ı yok, sahte `%50` ilerleme, şifreli oturum desteği ve testleri yok.
- **W19 — `ResultsModel::selectAllMatching` sahte dosya adları** (`results_model.cpp:373`): Sayfa dışı satırlar `"File #<id>"` olarak saklanıyor; canlı yenileme (`refreshLive`) `currentRowIndex` seçimini kaydırıyor.
- **W20 — `exportResultsCsv` ve `writeReport` kanıt-disk koruması eksik** (`scan_controller.cpp:1268-1343`).
- **W21 — i18n ve UI cila eksikleri:** ~20 çevrilmemiş metin, 4 `vanished` `.ts` kaydı, TR düz-dil kapısı yok, dar pencerede (640–880px) taşan üst barlar, görsel hiyerarşi/ikon/hover/tema anahtarı eksik.

### PERFORMANS DARBOĞAZLARI (Faz P)

- **P1 (`crypto/aes_xts.cpp`):** Her 16B blokta AES anahtar genişletme → önbellekli anahtar çizelgesi + runtime AES-NI (**500×+ hızlanma**).
- **P2 (`carver/signature_engine.cpp`):** `uint16_t` AC tablosu + 64-bit sıfır blok atlama + anlık header doğrulama + `endOffsetLimit` min-heap (**3–10× carving hızı**).
- **P3 (`db/metadata_store.cpp` & `api_scan.cpp`):** `markOverlappedDeleted` `std::lower_bound` (O(D log L)), `bb_scan_open` `MAX(id)`, bileşik indeksler, tarama sırasında `WAL + synchronous=NORMAL`.
- **P4 (`api_recovery.cpp` & `validation.cpp`):** `recoverWorker` içinde `DiskReader` yeniden kullanımı; `validation.cpp` erken `hasStructuralValidator` çıkışı.
- **P5 (`disk_reader_win.cpp`, `virtual_raid.cpp`, `memory_pool.cpp`):** Kalıcı `readEvent_` handle, sıfır-kopya `VirtualRaid::readInto`, `MemoryPool` mutex dışı temizlik + tavan.
- **P6 (`content_search.cpp`, `hex_search.cpp`):** Regex derlemesini döngü dışına alma, keyset sayfalama, çoklu iş parçacığı, ikili dosyalarda FTS atlama, tek tamponlu hex arama.
- **P7 (`fat_parser.cpp`, `partition_scanner.cpp`):** FAT sektör LRU önbelleği + `unordered_set` döngü tespiti; tek okuma birleştirme.
- **P8 (`crypto/sha256.cpp`, `audit_logger.cpp`):** Akışlı `Sha256Stream` sınıfı (kod tekrarını kaldırır, F3/F5 SHA-256 temelini sağlar).

### NOTE (Ölü kod ve Hijyen)

- **N1** `engine/src/byteback_engine.cpp/.h` sil (`CMakeLists.txt:43` + başlık).
- **N4–N10** Kalanlar: N5 `.part` devam/yeniden başla seçimi (F3), N6 `ScanController` (1389 satır) sadeleştirme, N7 bayat belgeler, N8 uninstaller `HKCU`/sessions seçeneği, N10 içerik araması çoklu iş parçacığı + ilerleme.

## 3. Uygulama Fazları ve Güncel Durum

### Faz A — Kritik düzeltmeler ✅ (Yerel doğrulandı; küçük açıklar Faz G'de kapanır)
- A1–A7 yerel olarak tamamlandı (`app.manifest`, `app.rc`, `bb_set_resource_dir`, tanı dışa aktarımı, `localPath`, `bb_recover_cancel`, `bb_raid_detect_ex`).
- Açık kalan yerel parçalar: yetkisiz başlangıç + eksik imza dosyası GUI uyarısı (Faz G), CI doğrulaması (Faz I).

### Faz B — Güvenlik ✅ (Yerel doğrulandı)
- B1–B5 tamamlandı (`sanitize.yml`, `fuzz.yml`, shredder/process_util ayrımı, kontrol karakteri/uzun yol testleri, `SECURITY-MODEL.md`, korumalı NSIS ACL).
- Açık kalan: `fuzz.yml` korpus dizini eklenmesi (Faz H), C6–C12 motor güvenlik/bellek düzeltmeleri (Faz B+).

### Faz B+ — Motor Kritik Hataları ve Ölü Kod Temizliği (Yeni — Öncelikli)
1. **B+1** `recovery_engine.cpp`: yazma/kapatma hata denetimi (`good()/fail()`), sıkıştırılmış NTFS `16 * clusterSize`, okuma hatası ofset koruması.
2. **B+2** `signature_engine.cpp`: ölü footer'sız imzalar için yapısal ayrıştırıcılar (OLE2, RAR, GZ, BZ2, XZ, ZST, FLAC, PSD, PE/ELF, PCAP, EVTX, VHD/QCOW2) veya güvenli politika + `safeSector` checkpoint kilidinin çözülmesi + `g_signatureOverlayPath` thread güvenliği + `globalSignatureCount` dinamikleştirme.
3. **B+3** `preview_reader.cpp`: `parseSpsDimensions` `cycles` üst sınırı (sonsuz döngü düzeltmesi), `extractMp4CoverImage` derinlik sınırı (≤32), sparse ilk run `firstRun` düzeltmesi.
4. **B+4** `fat_parser.cpp`: 64-bit `fatSector * bps`; `disk_reader_win.cpp`: descriptor sınır denetimi; `partition_scanner.cpp`: `logBlk <= 6` + `1082` byte kontrolü + hizalı okuma.
5. **B+5** `api_expert.cpp` & `disk_imager.cpp`: `onProgress` state/md5 sırası yarışı düzeltmesi, `canonicalDest` kullanımı, bisect iptal kontrolü, `badSectorReads_` sıfırlama + çift sayım düzeltmesi.
6. **B+6** `metadata_store.cpp` `quick_check` hatasında `false` dönüşü; `scan_coordinator.cpp` superfloppy Btrfs dalı + `scanStripedLvm` düzeltmesi; `api_scan.cpp` `offset_sectors` taşma kontrolü; `byteback_engine.cpp/.h` silme (N1).

### Faz P — Motor Algoritma ve Performans Yükseltmesi (Yeni)
1. **P1** `crypto/aes_xts.cpp`: önbellekli anahtar çizelgesi + runtime AES-NI (x86-64) + T-table fallback.
2. **P2** `carver/signature_engine.cpp`: `uint16_t` AC tablosu + 64-bit sıfır blok atlama + `endOffsetLimit` min-heap + anlık header elemesi.
3. **P3** `db/metadata_store.cpp` & `api_scan.cpp`: `markOverlappedDeleted` `std::lower_bound`, `bb_scan_open` `MAX(id)`, bileşik indeksler, tarama içi `WAL + synchronous=NORMAL`.
4. **P4** `api_recovery.cpp` & `recovery/validation.cpp`: `DiskReader` yeniden kullanımı + erken `hasStructuralValidator` çıkışı.
5. **P5** `io/disk_reader_win.cpp`, `fs/virtual_raid.cpp`, `memory/memory_pool.cpp`: kalıcı `readEvent_`, sıfır-kopya `readInto`, mutex dışı havuz temizliği + tavan.
6. **P6** `search/content_search.cpp` & `hex_search.cpp`: regex hoist, keyset sayfalama, çoklu iş parçacığı, ikili FTS atlama, tek tamponlu hex arama.
7. **P7** `fs/fat_parser.cpp`: FAT sektör LRU önbelleği + `unordered_set` döngü tespiti.
8. **P8** `crypto/sha256.cpp`: akışlı `Sha256Stream` + `audit_logger.cpp` tekilleştirme.

### Faz C — Sonuç deneyimi ✅ (Doğrulandı; C3 `PreviewPane` ve `selectAllMatching` düzeltmeleri Faz G'de)

### Faz D — Oturumlar (Kısmen mevcut → tamamla ve test et)
1. **D1** `%LOCALAPPDATA%\Byteback\sessions\<id>` + meta JSON (mevcut) + gizlilik notu.
2. **D2** `bb_scan_open_ex` (opsiyonel şifre/unlock + orphan `running` oturum kurtarma + gerçek taranan ilerleme oranı).
3. **D3** `SessionsPage.qml`: aç/devam/sil, hata geri bildirimi, `openSession` path traversal koruması.
4. **D4** Çökme sonrası devam teklifi + birim/entegrasyon testleri (`shell_sessions`).

### Faz E — Kaynaklar (E1/E2 mevcut → E3 tamamla)
1. **E1** Tüketici akışında "Disk imajı aç" (mevcut) + VHD/VHDX sabit/dinamik akışlı okuma (64 MiB sınırını kaldır).
2. **E2** Sürücü altında bölüm/birim listesi + bölüm tarama + kayıp bölüm bul (mevcut) + yükleniyor durumu + ComboBox senkron düzeltmesi.
3. **E3** Bölümlü BitLocker/LUKS (mevcut) + Uzman LVM/LDM hacim tespiti ve birleştirme facade (`bb_list_logical_volumes` / `lvm:`/`ldm:` desteği) + Storage Spaces tespit uyarısı.

### Faz F — Uzman araçları (Tamamla)
1. **F1** Sayfalı hex: dosya + ham disk/kaynak ofseti (`bb_read_source_range`), hex/ASCII arama (`bb_hex_search`), sayfa boyutu seçimi (512B/1K/4K), blok entropisi (`bb_calc_entropy`), asenkron okuma.
2. **F2** RAID kurucu: yapısal parametre kontrolleri (seviye/şerit/ofset/algoritma/sıra) + aday önizleme karşılaştırması (`bb_raid_preview_candidate`) + ek FS imzaları (GPT, NTFS `$MFTMirr`/yedek boot, FAT2, ext4 yedek SB, exFAT, XFS, Btrfs, APFS/HFS+).
3. **F3** İmaj: `bb_image_start_ex` (`resume_mode` devam/yeniden başla, `bb_image_stats` kötü sektör sayacı + harita özeti, SHA-256 + MD5).
4. **F4** SMART Bad/Warning'de "önce imaj al" önerisi (mevcut) + geri düğmesi bağlam düzeltmesi.
5. **F5** Rapor: `bb_recover_result_ex` / kurtarılan dosya MD5 + SHA-256 özetleri, `notes` alanı, `bb_case_info_get/set` (`metadata_store_case`), kanıt-disk koruma.

### Faz G — Sağlamlık ve Mimari
1. **G1** W2 bloklayan çağrıları (`detectEncryption`, `hexPage`, `verifyActivityLog`, `exportResultsCsv`, `writeReport`, `selectAllMatching`) asenkron işçilere taşı; CSV/rapor kanıt-disk koruması ekle.
2. **G2** Tek örnek kilidi (mevcut) + ikinci örnekte açık mesaj; yetkisiz başlangıç ve eksik imza kaynağı için GUI uyarı şeridi.
3. **G3** i18n TR/EN eksiksiz tamamlama (~20 eksik dizgi, 4 vanished temizliği, C++ `tr()`), QML girinti temizliği, `check_plain_language.cmake`'e TR tüketici sözlüğü ekleme.
4. **G4** Erişilebilirlik denetimi (`Accessible.*`, klavye navigasyonu, odak halkaları).
5. **G5** `ScanController` bölünmesi / yardımcılara ayırma (`session_store`, `report_exporter`) + `ResultsModel` gerçek dosya adı / canlı seçim koruması.
6. **G6** Önizleme koruma (`PreviewPane` yalnız görüntü + metin önizleme + yükleme göstergesi), NSIS kaldırmada isteğe bağlı kullanıcı verisi/ayar temizliği.

### Faz U — Profesyonel Modern Estetik Arayüz Yenilemesi (Yeni)
- **Tasarım Sistemi (`Theme.js` + `shell/qml/components/`):**
  - Rafine kurumsal masaüstü renk paleti (WCAG AA ≥4.5:1 açık/koyu tema + Sistem/Açık/Koyu seçici), 4/8px ritim, katmanlı yüzey hiyerarşisi (`surface`, `surfaceElevated`, `surfaceMuted`, `accentSoft`, `successSurface`, `badge`), tutarlı tipografi skalası.
  - Yeniden kullanılabilir bileşenler (`AppCard.qml`, `AppBadge.qml`, `StepHeader.qml`, `EmptyState.qml`, `ActionBar.qml`) — tümünde zorunlu `Text.PlainText` ve tüketici düz-dil uyumu.
  - Tüm sayfalarda birincil/ikincil buton hiyerarşisi (`highlighted: true`), kart hover/seçili/odak durumları, yumuşak geçişler, duyarlı (640–1600px+) taşmayan yerleşimler.
  - Adım göstergesi (Sürücü → Tarama → Sonuçlar → Kurtar), `ScanningPage` canlı hız/taranan boyut/geçen süre/Paused düzeltmesi, `ResultsPage` dinamik ızgara + kompakt filtre şeridi + kategori rozetleri, `ExpertDrivePage` etiketli disk haritası + LVM/LDM bölümü, `ExpertPage` tam hex inceleyici, `RaidPage` görsel RAID kurucu.

### Faz H — Belge ve CI düzeni
1. `README.md`, `CHANGELOG.md`, `docs/INSTALL-WINDOWS.md`, `docs/dev/SECURITY-MODEL.md`, `wiki/Security.md`, `wiki/Roadmap.md`, `wiki/FAQ.md` güncel v1.1 durumuna (kalıcı oturumlar, E1–F5, performans, güvenlik) senkronize edilir.
2. `.github/workflows/release-windows.yml` varsayılan sürüm `1.1.0`, `fuzz.yml` korpus dizini, `build.yml` manifest kontrolü eklenir.

### Faz I — Doğrulama ve yayın
1. Tam yerel matris: motor ctest, shell ctest (`shell_smoke`, `shell_scan_smoke`, `shell_plain_language`, `shell_i18n`, `shell_ssd_gate`, yeni oturum/performans/özellik testleri), taşınabilir paket + Qt PATH'siz smoke.
2. Fiziksel USB saha testi, push ve `v1.1.0` yayını kullanıcı onayıyla.

## 4. Doğrulama komutları
- `cmake --build engine/build --config Release --target byteback_tests --parallel 4; ctest --test-dir engine/build -C Release --output-on-failure -j 4`
- `cmake --build shell/build --config Release --parallel 4; ctest --test-dir shell/build -C Release --output-on-failure`
- `powershell -File scripts/package-windows.ps1 -Version 1.1.0` + Qt'siz PATH ile staged smoke

## 5. Uygulama ve Yerel Doğrulama Sonucu (2026-12-12)

| Faz | Durum | Özet & Kanıt |
|---|---|---|
| Faz B+ (Kritik Motor Hataları & Ölü Kod) | ✅ Tamamlandı | `recovery_engine.cpp` yazma/flush/hata kontrolü + sıkıştırılmış NTFS düzeltmesi; `preview_reader.cpp` H.264 SPS sonsuz döngü + MP4 derinlik sınırı + sparse `firstRun`; `fat_parser.cpp` 64-bit >4 GiB ofsetler; `disk_reader_win.cpp` sınırlı descriptor okuma; `partition_scanner.cpp` ext4 sınır + `logBlk<=6` UB düzeltmesi; `api_expert.cpp`/`disk_imager.cpp` veri yarışı/TOCTOU/bisect iptal/çift sayım düzeltmesi; `metadata_store.cpp` bozuk DB reddi; `scan_coordinator.cpp` superfloppy Btrfs; `signature_engine.cpp` mutex + dinamik sayaç + checkpoint kilidi çözümü; `byteback_engine.*` silindi. |
| Faz P (Motor Algoritma & Performans) | ✅ Tamamlandı | `aes_xts.cpp` döngü dışı anahtar çizelgesi + CPUID runtime AES-NI; `signature_engine.cpp` `uint16_t` AC tablosu + 64-bit sıfır blok atlama + min-heap süre bitimi; `metadata_store.cpp` `std::lower_bound` overlap + `getMaxFileId` + bileşik indeksler (`synchronous=FULL` dayanıklılık sözleşmesi korundu); `validation.cpp` erken `hasStructuralValidator`; `api_recovery.cpp` ortak `DiskReader`; `disk_reader_win.cpp` kalıcı `readEvent_`; `memory_pool.cpp` mutex dışı sıfırlama + 128 MiB tavan; `content_search.cpp` regex hoist + `startByteOffset`; `hex_search.cpp` tek tampon + `memchr`; `fat_parser.cpp` 512-sektör FAT32 önbelleği + `unordered_set`; akışlı `crypto::Sha256` (`audit_logger.cpp` tekilleştirildi). |
| Faz D / E / F (Facade & Uzman Motor) | ✅ Tamamlandı | `bb_scan_open_ex` (orphan kurtarma + gerçek ilerleme + unlock), `lvm:`/`ldm:` çoklu disk kaynak birleştirme, `bb_read_source_range`, `bb_hex_search_source`, `bb_calc_entropy`, `bb_raid_preview_candidate`, genişletilmiş `raid_detect` FS imzaları (GPT/exFAT/XFS/Btrfs/HFS+/APFS), `bb_image_start_ex` (resume kontrolü), `bb_image_sha256`, `bb_image_bad_sectors`, `bb_recover_file_hashes`, `bb_case_info_get`/`set`, ABI pinleri (`api_layout_pins.cpp`, `test_api_header.cpp`), uçtan uca `ApiExpert.PhaseDEFExtendedFacadeEndToEnd` testi. |
| Faz G & U (Shell Mimarisi & Modern Arayüz) | ✅ Tamamlandı | Asenkron şifreleme/hex/audit/CSV/rapor işçileri, CSV/rapor kanıt-disk koruması, `openSession` path-traversal reddi, `ResultsModel::selectFileId`/`indexOfFileId` + gerçek dosya adları; yeni WCAG AA Açık/Koyu/Otomatik tema sistemi (`Theme.js`), `StatusBadge.qml`, `StepBar.qml`, üst çubuk (tema/TR-EN/Uzman/Hakkında), 15 modernleştirilmiş QML sayfası (`ScanningPage` canlı telemetri + Paused düzeltmesi, `ResultsPage` duyarlı yerleşim, `PreviewPane` görüntü+metin önizleme, `ExpertPage` tam hex/arama/entropi, `RaidPage` RAID/LVM2/LDM kurucu + canlı önizleme, `ExpertImagePage` `.part` devam + MD5/SHA-256, `ExpertDrivePage` etiketli disk haritası + SMART rozeti, `ExpertResultsPage` vaka notu + içerik eşleşmesinden doğrudan seçim), `shell_scan_sessions` testi. |
| Faz G3 & H (TR/EN i18n, Belge, CI) | ✅ Tamamlandı | `lupdate` + `lrelease` ile `403/403` (%100) Türkçe çeviri + `qtbase_tr.qm` yükleyici, `check_plain_language.cmake` Türkçe tüketici denetimi, `installer/byteback.nsi` (aktif süreç/geri alma koruması), `scripts/package-windows.ps1` (üst klasörlü ZIP, MSVC CRT doğrulaması, `SHA256SUMS.txt`), `CHANGELOG.md` ve `PLAN.md` güncellendi. |
| Faz I & Adversarial Hardening + Dalga 2/3 + Tam Denetim (v1.1.0) | ✅ Geçti | **Tüm 22 CRITICAL + 18 WARNING + son uçtan uca motor/RAID/kripto/IO/shell denetimi kapatıldı:** VHD/VHDX >64 MiB akışlı okuyucu; NTFS LZNT1 CU pencereleme + kapasite taşma koruması + `USN_RECORD_V3` + `$ATTRIBUTE_LIST` birleştirme + 1 MiB toplu INDX; ext4 kök inode 2 / 128 MiB extent / 64-bit bitmap; exFAT `NoFatChain` & Allocation Bitmap; XFS `agblklog+inopblog` & `FsbToByteOffset`; Btrfs `DUP`/`RAID1`; APFS volume OMAP/katalog B-tree; HFS+/HFSX B-tree; EXIF-thumbnail JPEG koruması; `DedupIndex` resume/clear; FTS5 `MATCH`; RAID-1E tek×tek + RAID-6 çift-disk; BitLocker ayrık-tag CCM + 12B `FVE_DATUM_KEY`; VMDK/QCOW2/DMG/VHDX kenar düzeltmeleri; Win32 `OVERLAPPED` IOCTL + NVMe SMART `FIELD_OFFSET`; Carbon Studio (Dark) & Swiss Alabaster (Light) sol-ray arayüz + Win11 DWM başlık çubuğu, `openSession(false)` kilitlenme çözümü, klasör ağacı/RAID parite/USN/önbellek düzeltmeleri, kapatma onayı ve yönetici olarak yeniden başlatma. **Engine Release:** `1060/1064` geçti (`4` opsiyonel atlandı, `0` hata). **Shell:** `22/22` geçti (`446/446` TR çeviri, `0` unfinished). **Paketler:** `dist/byteback-1.1.0-win64-portable.zip` + `dist/byteback-1.1.0-win64-setup.exe` + `dist/SHA256SUMS.txt`; Qt'siz PATH smoke: `RESOURCE_SIGNATURES=61`, `QML_SMOKE_OK text=162`, `drives=2`, `SMOKE_OK`, `QT_FREE_SMOKE_RC=0`. |

## 6. Sonraki Ana Plan (v1.2 – v2.0 Rakip Paritesi)

Ticari liderlerle (Disk Drill, R-Studio, UFS Explorer, DMDE, PhotoRec, ddrescue) aradaki tüm yetenek açıklarını faz faz kapatacak ayrıntılı uygulama planı [docs/COMPETITOR_PARITY_ROADMAP.md](docs/COMPETITOR_PARITY_ROADMAP.md) dosyasında tanımlıdır.

### Kalan / Kapsam Dışı (Yalnız Ortam/Donanım Bağımlı)
- **Yönetici (Admin) gerektiren testler:** `VolumeMapper.ResolveSystemVolumeIfAccessible` (`\\.\C:` ham erişim) ve yükseltilmiş NSIS ACL kurulumu bu standart kullanıcı kabuğunda çalıştırılamaz.
- **Harici araç gerektiren testler:** `Ewf.OptionalEwfinfoCrossCheck` (`BYTEBACK_EWFINFO` harici `ewfinfo` ikilisi), Linux `g++ -fsyntax-only` ve libFuzzer (yerel makinede `g++`/`clang++` yok; 50 değiştirilen dosyada statik POSIX denetimi yapıldı ve temiz).
- **Qt WebP/TIFF eklentileri:** Yerel Qt 6.8.3 kurulumu (`C:/Qt/6.8.3/msvc2022_64/plugins/imageformats/`) yalnız `qgif/qico/qjpeg/qsvg` içerir; RAW/TIFF dosyaları motorun gömülü JPEG küçük resim çıkarıcısıyla (`image/jpeg`) önizlenir.
- **Fiziksel USB saha testi ve git commit/push:** Kullanıcı onayı ve gerçek donanımla yapılır.

---

## v2.0.0 Teslim Kaydı (2026-12-13)

v1.1 sonrası tüm iş `docs/COMPETITOR_PARITY_ROADMAP.md` Faz 1–5 kapsamında yürütüldü; ayrıntı `CHANGELOG.md` [2.0.0] bölümünde. Kanıt zinciri:

| Kapı | Kanıt |
|---|---|
| Windows+macOS+Linux CI yeşil | tag adayı `84b97c3` — 8/8 check success (matrix 6/6 + POSIX syntax proof + sanitizers) |
| Release paketleme (3 platform) | dry-run validasyonları yeşil; yayınlanan asset'ler: `byteback-2.0.0-win64-setup.exe`, `-win64-portable.zip`, `-macos.dmg`, `-linux-amd64.deb` |
| Rescue ISO QEMU | run `49110770623` — BOOT_OK→KIOSK_OK zinciri, 8 dk crash-loop'suz kiosk; publish yalnız boot-gate sonrası |
| Remote agent LAN scan E2E | TLS 1.3 PSK loopback E2E 13/13 (`RemoteAgent.*`); spec satırı 321 PSK'ya açıkça izin verir |
| İmza/sertifika | sertifika yapılandırılmadığı için gate vacuous; SBOM + attestation tüm artefaktlarda |

Bilinen sınırlar (tag anı): macOS arm64-only (Universal2 backlog); VeraCrypt consumer UI affordance yok (engine açıyor); Linux/macOS imzasız.

### Yayın sonrası düzeltmeler (main'de, v2.0.1'e)

- Windows publish race fallback + platforma özgü checksum/SBOM isimleri (`SHA256SUMS-windows.txt` vb.) — v2.0.0 publish'inde `SHA256SUMS.txt` çakışması manuel birleştirmeyle giderildi (`SHA256SUMS-merged.txt`).

---

## Devir & Kurtarma Kaydı (2026-12-13, v2.1 hazırlık)

**Tamamlananlar (`wip/marathon-incomplete` (`5123c14`) ayıklama + denetim + VeraCrypt UI):**
1. **520/528-byte SAS/SAN sektör mutasyonu** — `engine/include/io/sector_mutation.h`, `disk_reader_win.cpp`, `disk_reader_posix.cpp`, `test_disk_reader_mem.cpp` (`9/9` `SectorMutation`/`DiskReaderMem` geçti).
2. **Tam ATA/NVMe SMART öznitelik tablosu + verdict + UI** — `smart_data.cpp`, `smart_monitor.cpp`, `smart_monitor_posix.cpp` (SAT PASS-THROUGH(16) `0xB0`/`0x4F`/`0xC2` düzeltmesi dahil), `byteback_api.h` (`bb_drive_health_verdict`, `bb_smart_attribute_info`, `bb_drive_health_info` ABI pinleri), `ExpertDrivePage.qml` tablo + NVMe metrikleri (`availableSpare < 0` korumalı), `ScanTypePage.qml` verdict uyarısı (`39/39` `AtaHealth`/`ApiLayoutPins`/`ApiScan` geçti).
3. **GoPro/DJI moov-guided video de-interleaving & onarımı** — `parseMoovSampleIndex`, `MoovClusterWalker`, `analyzeMoovSampleIndex`, `scanStandaloneMoovs`, `tryMoovGuidedDeinterleave` (sırasız `stss` sıralaması, `candidates.empty()` erken çıkışı, tam küme okumalı eviction koruması ve 1:1 interleave slack artışı dahil) + 4 yeni birim/E2E testi (`25/25` `VideoReconstructor` geçti).
4. **VMFS-5 kurumsal ESXi parser + silinmiş FD taraması + SHR public scan testi** — `vmfs_parser.cpp/h`, `partition_scanner`, `unallocated_map`, `discovery_sources`, `scan_coordinator`, `test_vmfs_parser.cpp` (`volBuf[512]` -> `volBuf[1024]` kritik stack over-read ve iki test sabiti düzeltildi) + `test_raid_detect.cpp` public `bb_scan_*` SHR testi (`103/103` `Vmfs`/`RaidDetect`/`UnallocatedMap`/`PartitionProbe`/`DiscoverySources` geçti).
5. **VeraCrypt tüketici UI kilit açma seçeneği** — `ScanTypePage.qml` opt-in `veraCryptToggle`, `ScanController::startScan(..., explicitEncryption)` + `meta.json` `encryptionKind` kaydı (`openSession` devam/açma destekli), `ssd_gate.cpp` testi + %100 Türkçe çeviri (`506/506`, `0` unfinished).

**Doğrulama kanıtı (çalışma ağacı, commit atılmadı):**
- Engine tam paket: `1350/1354` geçti, `4` opsiyonel/admin atlandı, `0` hata (`70.76 s`).
- Qt shell tam paket: `24/24` geçti (`shell_smoke`, `shell_plain_language`, `shell_ssd_gate`, `shell_i18n` dahil, `11.76 s`).
- POSIX statik denetim: tüm yeni dosyalarda açık `std::min<T>`/`std::max<T>` ve sıfır `unix`/`linux` tanımlayıcısı.

**Kalan backlog:** Recovery Vault, AFF4, Drobo BeyondRAID (GPL lisans sorunu çözülmeden başlama), macOS Universal2, VMFS-6 diyalekti.

---

## Adversarial Denetim İyileştirme & Windows Rakip Paritesi Kaydı (2026-12-14, Faz A–I)

`adversarial_review_v2.md` raporundaki **20 CRITICAL + 16 WARNING + 8 NOTE + Bölüm 4 Windows rakip açıklarının tamamı** (macOS/Linux kapsam dışı) faz faz uygulanıp yerelde commitlendi ve doğrulandı:

| Faz | Commit | Kapsam & Kanıt |
|---|---|---|
| Faz A | `9181008` | Bellek güvenliği, `bb_raid_detect_ex` >16 sınır düzeltmesi, `bb_repair_media_file` kanıt koruması, `bb_repair_partition_table_preview` JSON escape + `-2` + iptal, `bitlocker_unlock`/`ntfs_efs_dedup`/`video_reconstructor` taşma düzeltmeleri. |
| Faz B | `cc7a0b5` | BitLocker `.BEK`/`Clear-Key` `bb_scan_create_ex` izni, gerçek `0x0007` 16-sektör başlık overlay'i, Elephant Diffuser tam-sektör XOR + AES-128 tweak anahtarı, RAID içi şifreleme tespiti/kilidi, VeraCrypt Serpent/Twofish/8 kaskad/Whirlpool-512/sektör-62. |
| Faz C | `abab253` | NTFS WOF LZX-32K, gerçek `$EFS` `.PFX` RSA+AES/3DES/DESX çözme, Server Dedup TLV/BCHP/STMP, canlı+ham VSS tarama köprüsü, SQLite kalıcı NSRL önbelleği + `bb_scan_set_hide_known_os`. |
| Faz D | `7e7dd51` | ZFS ZSTD kurtarma + RAID-Z2/Z3 kısmi son satır Horner düzeltmesi, gerçek 64-bit VMFS-6 (4 KiB FD / 512 MiB LFB / multi-extent), heterojen katmanlı Storage Spaces + 4Kn GPT, bozulmuş Btrfs RAID5/6, ReFS ADS, RAID 50/60/5E + 64 üye `uint64_t` maske + katmanlı/fiziksel RAID. |
| Faz E | `894e7b7` | `signatures-pro.json` tekilleştirme (`569->352`, sıfır `<?xml `) + sahte `parseValidatedBinary` kaldırıldı (**639 dürüst aktif imza / 216 format**), ProRes/MJPEG akışlı hızlı yol + `nextTrackId`, TIFF Big-Endian `SHORT` + IFD döngü koruması, gerçek Win32 ham disk klonlama (kilit/dismount/`NO_BUFFERING`/bisect/fail-closed sistem diski koruması), Split-RAW bisect + `bb_image_start_v3`, gerçek MBR/GPT `bb_apply_partition_table_repair` + CRC-32 `"BBPTUNDO"` geri alma. |
| Faz F | `f511795` | SQLite `parent_dir` + küçük harf `extension` + bileşik indeksler (`user_version=4`, `synchronous=FULL` korundu), indeksli `GROUP BY parent_dir` klasör sorgusu, `files_fts` FTS5 arama, `bb_query_selected_bytes` tekilleştirme, AVX2 `_mm256_zeroupper()` + GCC/Clang target dispatch. |
| Faz G | `d7a023c` | Sıfır-kopya sanal ISO-9660/Joliet hacmi, iOS yedek (`Manifest.db` / `iosbackup:`), Windows WPD COM MTP + bloklamayan ADB Android (`android:`), Windows iSCSI LUN / eşlenmiş SMB + `smb://`, `bb_list_mobile_sources` API + `DrivePage` entegrasyonu. |
| Faz H | `071ab9c` | WinFsp 2.x ABI pinleme + `&impl_->iface` stack UAF + `Flags=0x0206` + dizin sayfalama + dinamik sürücü harfi, değişmez sürümlü SHA-256 Recovery Vault + geri yükleme + `HWND_MESSAGE` bildirim, 32 MiB/EXIF WIC + gerçek OLE2 CFBF (Türkçe CP1254/UTF-16LE) + ZIP/TAR/7z önizleme + %100 bellek içi MF/WinMM ses + video oynatma, UAC WinPE ISO/USB + paketleme, tüm Expert/RAID/Consumer QML sayfaları ve `645/645` (%100, 0 unfinished) Türkçe çeviri. |
| Faz I | `b69721f` | `ApiRaid` güncel şifreleme tespiti beklentisi + tam motor (`1386/1390` geçti, `0` hata, `4` opsiyonel/admin atlandı, `64.18 s`) ve tam Qt shell (`25/25` geçti, `0` hata, `12.49 s`) regresyon doğrulaması + doküman/denetim kaydı senkronizasyonu. |

---

## Windows Rakip Kıyaslama Kapanış Kaydı (2026-12-14, Faz J–N)

`competitor_benchmark_v3.md` raporunda saptanan yazılımla üretilebilir tüm Windows farkları faz faz kapatılıp doğrulandı:

| Faz | Commit | Kapsam & Kanıt |
|---|---|---|
| Faz J | `7b22489` | `pro_format_parsers.cpp` içine 190+ gerçek, taşma-korumalı, fail-closed yapısal boyut ayrıştırıcısı + Nikon `.nraw`/`.nev`; **400+ aktif benzersiz format / 800+ aktif imza** (Disk Drill 6 ~400 eşiğini geçti). |
| Faz K | `e5e407e` | VeraCrypt Camellia-256 & Camellia-Serpent (RFC 3713 vektörü), ZFS çoklu-vdev (`dvaVdev > 0`) + native AES-128/192/256-GCM/CCM, Storage Spaces `"SJRN"` CRC-32 Dirty Parity Journal, BSD UFS1/2 salt-okunur FS parser + `ufs_superblock` şablonu (`PhaseKEnterprise` 4/4). |
| Faz L | `a76ca83` | Şifreli iOS 10.2+ Yedek `BackupKeyBag` TLV + çift PBKDF2 (SHA-256→SHA-1) + RFC 3394 AES-KW + bellek içi `sqlite3_deserialize` `Manifest.db` + akışlı AES-256-CBC dosya kurtarma (`BB_ENCRYPTION_IOS_BACKUP=6`, `BB_UNLOCK_IOS_BACKUP=9`, bayt-birebir E2E testi). |
| Faz M | `317476e`, `3a6acd0` | CRC-32 `"BBHXUNDO"` yedekli ham hex sektör yamalama (`bb_apply_sector_patch` / `bb_restore_sector_patch_undo`, fail-closed sistem diski koruması), kalıcı `--vault-daemon` + `HKCU\...\Run` açılış kaydı, `--add-vault-folder` + Explorer sağ-tık menüsü (`HKCU` + NSIS `HKLM`), Qt UI bağlama (`ScanTypePage`, `ExpertPage`, `ExpertDrivePage`) ve `665/665` (%100, `0` unfinished) Türkçe çeviri. |
| Faz N | `c318a32` | Tam motor paketi (`1393/1397` geçti, `4` opsiyonel/admin atlandı, `0` hata, `71.40 s`), tam Qt shell paketi (`25/25` geçti, `0` hata, `12.00 s`) ve `scripts/package-windows.ps1` taşınabilir paket + Qt-bağımsız `PATH` `--smoke` (`RESOURCE_SIGNATURES=617`, `QML_SMOKE_OK text=202`, `SMOKE_OK`, exit `0`). |

---

## Tam Rakip Paritesi Sıçrama Kaydı (2026-12-14, Faz O–T)

Disk Drill 6.3, R-Studio 9.5 Technician, UFS Explorer Pro 10 ve DMDE 4.4 karşısındaki tüm yazılımla üretilebilir Windows x64 farkları faz faz kapatılıp yerelde commitlendi ve doğrulandı:

| Faz | Commit | Kapsam & Kanıt |
|---|---|---|
| Faz O | `ea86a6d` | ZFS çoklu-vdev & native AES-GCM/CCM uçtan uca bağlama (`BB_ENCRYPTION_ZFS_NATIVE=7`, `BB_UNLOCK_ZFS_NATIVE=10`, `ZfsPoolVolume`), RAID-4 + Reverse RAID + Özel Eşlik Gecikmesi (`delay=1..256`, `reverse=1`), Storage Spaces çoklu eşlik grubu (`1..16`) + GF(256) çift eşlik (`16..32` sütun) (`47/47` test). |
| Faz P | `9b4a1d7` | LVM2 Thin Provisioning (`dm-thin` 2 seviyeli B-tree + `LvmThinVolume`), Linux eCryptFS (`BB_ENCRYPTION_ECRYPTFS=8`, `BB_UNLOCK_ECRYPTFS=11`, `ecryptfs:`), WD USB Donanım Köprüsü (Initio/JMicron/Symwave/Oxford, `BB_ENCRYPTION_WD_BRIDGE=9`, `BB_UNLOCK_WD_BRIDGE=12`), Şifreli DMG v2 (`encrcdsa`) (`54/54` test). |
| Faz Q | `715c0c9` | Linux F2FS salt-okunur parser + `f2fs_superblock` şablonu, Apple Fusion Drive (`ApfsFusionVolume` + `nx_fusion_mt_oid` Middle Tree + `fusion:` URI), ReFS 3.14 & ReFS Data Deduplication (`$REPARSE_POINT 0xC0`) (`77/77` test). |
| Faz R | `9e6cfcf` | `RuntimeImageVolume` canlı tek-okuma önbellek imajı + `.rtmap`/`.map` (`bb_scan_set_runtime_image`), `ThermalGuard` aşırı ısınma oto-duraklatma (`bb_scan_set_thermal_limit`), seçici Win32 I/O hata kodu atlama/tekrar (`bb_set_io_error_policy`), AFF4 1.0 okuyucu/yazıcı (`aff4_source.cpp`), ACR moovsuz parçalanmış kamera video sentezi + Sony XAVC/Canon CRM/Insta360 gyro trailer (`62/62` test). |
| Faz S | `fbe1cb9` | SQLite silinmiş satır/freeblock/freelist/WAL adli analizi + iOS/WhatsApp mobil eser çıkarıcı (`bb_extract_mobile_artifacts`), Android `.ab` (düz + AES-256-CBC PBKDF2) + root ADB & iOS USB kancaları, `bb_find_duplicates`, `bb_analyze_folder_space`, oto-GPT-CRC-32 şablon alan yamalayıcı (`bb_patch_hex_template_field`), gerçek Windows Oturum 0 SCM hizmeti (`--install-service`/`--uninstall-service`/`--vault-service`) (`27/27` test). |
| Faz T | *(tamamlandı)* | Qt 6.8.3 UI bağlama (`ScanTypePage`, `RaidPage`, `ExpertPage` etkileşimli şablon editörü + çok adımlı geri alma, `ExpertDrivePage` SCM servisi + mobil/yinelenen/alan araçları, `PreviewPane` senkron video+ses), `706/706` (%100, `0` unfinished) Türkçe çeviri, tam motor (`1411/1415`, `0` hata, `61.55 s`), tam kabuk (`25/25`, `0` hata, `11.39 s`) ve Qt-bağımsız `v2.0.0` taşınabilir paket `--smoke` (`RESOURCE_SIGNATURES=617`, `QML_SMOKE_OK text=207`, `SMOKE_OK`, exit `0`). |

---

## v2.1.0 Kapsamlı Mühendislik Denetimi ve İyileştirme Kaydı (2026-12-29)

v2.1.0 kapsamındaki **Dalga 0–7** uçtan uca mimari denetim, gerçek on-disk standart geçişi ve doğrulama defteri [docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md](docs/ENGINEERING_AUDIT_AND_MASTER_PLAN.md) belgesinde tutulmaktadır. Özet doğrulanmış metrikler:

- **Motor GoogleTest paketi:** **1,653+ test** (`1,653/1,657` geçti, `4` opsiyonel/yönetici atlandı, `0` hata; `~51 s` Release).
- **Qt 6.8.3 Shell CTest paketi:** **27/27 geçti** (`0` hata; `~6.3 s` Release) — `shell_smoke`, `shell_scan_smoke`, `shell_plain_language`, `shell_ssd_gate`, `shell_i18n` (otomatik mojibake + zero-unfinished kapısı), `shell_health_vault` (`Qt6Core`-only), `shell_results_paging`, `shell_scan_hex_interpreter_and_csv`, `shell_vault_agent_version` dahil.
- **Yerelleştirme:** **896/896 (%100) İngilizce & Türkçe** (`0` unfinished, `0` mojibake).
- **C ABI yüzeyi:** **80 sabitlenmiş public `bb_*` fonksiyonu** ve **23 layout-pinned yapı** (`api_layout_pins.cpp` & `test_api_header.cpp`).
- **Temel mimari teslimatlar:** Sertleştirilmiş uzman yazma sınırları + `AuditLogger` yazma kaydı + `byteback-agent` `127.0.0.1`/128-bit PSK/havuz/throttle; gerçek `libewf`-uyumlu EnCase EWF-E01 & tam AFF4 v1.0 & 20 gerçek-spec dosya sistemi; AVX2/SSSE3/SSE2/NEON $\text{GF}(2^8)$ RAID-6 & tam VeraCrypt/BitLocker/LUKS/FileVault2/OpenZFS/eCryptFS/WD Bridge; OpenSuperClone-sınıfı donanım G/Ç & 0.5 sn SSD TRIM/DZAT ön-tanı (`bb_probe_trim_status`); 400+ akışlı carver + BGC 2.0 + ACR 2.0; O(log N) AVL `DedupIndex` + O(1)-RAM keyset resume + SQLite/iOS 16–18/WhatsApp/WPD COM MTP; modüler Qt 6.8.3 denetleyicileri + ayrık `Qt6Core`-only `asInvoker` `byteback-vault-agent` + WinPE `/DELAYLOAD:mfplat.dll;mfreadwrite.dll`.
