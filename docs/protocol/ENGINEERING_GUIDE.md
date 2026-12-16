# GOLEY REVERSE ENGINEERING & EMULATOR PROJE REHBERİ (CLAUDE.MD)
> **Hedef Kitle:** Bu projeyi devralacak yapay zeka ajanları (Claude, Gemini, GPT) ve tersine mühendisler.  
> **Konu:** Orijinal Joygame/Netmarble Goley istemcisinin (Gamebryo 2.3 + AniPark Engine, 2013-2015) canlandırılması, tersine mühendisliği ve Rust emülatörü (`goley-server`).

---

## 1. PROJENİN AMACI VE VİZYONU

Bu projenin nihai amacı, 2013-2015 yılları arasında Joygame tarafından Türkiye'de yayınlanan, Netmarble/CJ E&M tarafından geliştirilen popüler çevrimiçi futbol MMO oyunu **Goley**'i, istemci ikilisine (`BinaryTr.bin` / `BinaryTr.exe`) dokunmadan (veya sadece bellek seviyesinde baypas/hook uygulayarak) **%100 otantik** çalışan bir tersine mühendislik sunucusuyla (`goley-server`) yeniden hayata geçirmektir.

---

## 2. DOSYA VE DİZİN HARİTASI

Tüm proje `D:\goley` kök dizininde yer almaktadır. Anahtar dizin ve dosyalar:

```
D:\goley\
├── CLAUDE.md                                            # Bu rehber dosya
├── OYUNU_BASLAT.bat                                     # Sunucu + Client tek tıkla başlatıcı
├── OYUNU_BASLAT.ps1                                     # PowerShell launcher (UAC, NetRedirect, Injection)
│
├── goley-reverse(takım paketi açılıyor)\
│   ├── Gemini\goley-server\                             # [AKTİF GELİŞTİRME PROJESİ]
│   │   ├── Cargo.toml                                   # Rust workspace / manifest
│   │   ├── APP\release\goley-server.exe                 # Dağıtılan aktif release sunucu binary'si
│   │   ├── APP\CALENTON\release\goley-server.exe        # Yedek release binary konumu
│   │   └── crates\server\src\
│   │       ├── lib.rs                                   # Modül ihracı ve servis tanımları
│   │       ├── main.rs                                  # Sunucu CLI başlatıcısı (Auth, Entry, Lobby, Battle)
│   │       ├── auth.rs                                  # Port 8000: Stream cipher el sıkışması & Auth gate
│   │       ├── entry.rs                                 # Port 2270: Takım oluşturma sihirbazı (Stage 1..4)
│   │       ├── starter_rosters.rs                       # Türkiye Süper Ligi (10 kulüp) orijinal kadro veritabanı
│   │       ├── lobby.rs                                 # Port 2271: Lobi, Takım Yönetimi (EditTeamPane), Odalar
│   │       ├── lobby_burst_data.rs                      # Statik burst paket baytları (PKT_31..PKT_45)
│   │       ├── room.rs                                  # Oda yönetimi, slot seçimi, hazır/başlat, maç parametreleri
│   │       ├── battle.rs                                # Port 20260: Battle Relay (ProudNet P2P/UDP)
│   │       ├── chat.rs                                  # Lobi & Oda sohbeti, duyurular, GM komutları
│   │       └── shop.rs                                  # Mağaza paketleri, drop havuzları ve kart animasyonları
│   │
│   └── Gemini_release\goley-client\APP\CALENTON\release\
│       ├── goley-boot.exe                               # Themida unpack + late inject launcher
│       ├── goley_shim.dll                               # Ağ yönlendirici & bellek kanca DLL'i
│       └── patches.toml                                 # GameGuard bypass & Error99 patch konfigürasyonu
│
├── goley-reverse-sandbox-master\
│   └── goley-reverse-sandbox-master\docs\runtime\evidence\
│       ├── card_data_id_map.tr.csv                      # 10.021 satırlık kart ID -> Oyuncu adı resmi haritası
│       ├── 2026-09-12-night-E-card-pool.md              # 217 baytlık (0xD9) kart stride derin IDA analizi
│       └── *.md                                         # Protokol ölçümleri ve disassembly kayıtları
│
├── Goley tüm dosyalarım\Goley tüm dosyalarım\Goley\binarycache\
│   ├── TeamBook_Server.vlcache                          # Kulüp kimlikleri ve yıl eşleşmeleri
│   ├── TeamSelect_Server.vlcache                        # Sihirbaz star oyuncu kart ID'leri
│   └── PlayerCard_Turkey_Server.vlcache                 # Orijinal Türk oyuncu kart verileri
│
└── C:\Joygame\Goley\
    ├── BinaryTr\BinaryTr.bin                            # Orijinal client binary (Themida korumalı)
    ├── Data\                                            # Oyun veri paketleri
    └── DataTr\                                          # Türkçe lokalizasyon paketleri
```

### Önemli Çalışma / Dump Dosyaları
- **Bellek Dökümü:** `C:\Users\mdn\AppData\Local\Temp\goley-unpacked.dump` (22.6 MB, `0x00400000` base adresinde birebir eşlenmiş, Themida'dan arındırılmış bellek kopyası).
- **Yerel AI Delegasyonu:** `C:\Users\mdn\.gemini\config\skills\claude-code-delegate\scripts\delegate.py` (Local Free Claude Code proxy: `http://127.0.0.1:8082`).

---

## 3. PROTOKOL VE OYUN MİMARİSİ (LIFECYCLE)

Goley istemcisi 4 ana port ve faz üzerinden sunucuyla haberleşir:

```mermaid
sequenceDiagram
    autonumber
    actor Player as İstemci (BinaryTr)
    participant Auth as Auth (8000/tcp)
    participant Entry as Entry (2270/tcp)
    participant Lobby as Lobby (2271/tcp)
    participant Battle as Battle Relay (20260/udp)

    Note over Player,Auth: FAZ 1: KİMLİK DOĞRULAMA
    Player->>Auth: Frame 0 (0x32 magic, stream cipher setup)
    Auth->>Player: Setup Reply + LOGIN-OK (0, 1) + Handoff to 2270

    Note over Player,Entry: FAZ 2: GİRİŞ & TAKIM SİHİRBAZI (WIZARD)
    Player->>Entry: (0, 0) Stream cipher setup
    Entry->>Player: (0, 0) Setup + (0, 1) State transition
    Player->>Entry: (0, 9) Stage 1: Takım İsmi kontrolü
    Entry->>Player: (0, 11) İsim geçerli / boşta
    Player->>Entry: (5, 4) / (7, 0) Lig ve Kulüp listesi talebi
    Entry->>Player: PKT_36_LEAGUE_CLUBS & PKT_35_MULTI_LEAGUE
    Player->>Entry: (5, 1) Stage 2: Kulüp Seçimi Onayı
    Entry->>Player: (5, 1) Başarı yanıtı + S2C (8, 1) Başlangıç Kart Havuzu
    Player->>Entry: (22, 7) Stage 3: Deste Açım Ekranı (Card Pack Reveal)
    Entry->>Player: (22, 7) 11 adet kulüp futbolcusu
    Player->>Entry: (27, 0) Envanter Kaydı
    Entry->>Player: (27, 0) 16 futbolcu (11 ilk 11 + 5 yedek)
    Player->>Entry: (5, 3) Sihirbazı Bitir ve Lobiye Geç
    Entry->>Player: (0, 1) State Transition OK -> Handoff to 2271

    Note over Player,Lobby: FAZ 3: LOBİ & TAKIM YÖNETİMİ
    Player->>Lobby: (0, 0) Handshake
    Lobby->>Player: Cipher + (0, 1) LOGIN-OK + (0, 3) Channel + Burst
    Lobby->>Player: (5, 5) Oyuncu Özeti (Altın, JoyPara, Level)
    Lobby->>Player: (8, 1) + (8, 4) + (8, 6) Kulüp Kart Kütüphanesi
    Lobby->>Player: (27, 0) Kadro Envanteri
    Lobby->>Player: (100, 15) EditTeamPane (4-4-2 Dizilişi ve Saha Yerleşimi)
    Lobby->>Player: (3, 1) Oda Listesi

    Note over Player,Battle: FAZ 4: ODA & MAÇ (BATTLE)
    Player->>Lobby: (3, 3) / (106, 0) Oda Kurma / (3, 21) Hazır
    Lobby->>Player: (107, 0) Maç Kurulumu + Relay Bilgisi (127.0.0.1:20260)
    Player->>Battle: ProudNet P2P UDP El Sıkışması
```

---

## 4. KESİN PROTOKOL KURALLARI (ALTIN ÖLÇÜMLER)

Tersine mühendislik sırasında doğrudan istemci montaj kodu (`goley-unpacked.dump`) üzerinden doğrulanmış kurallar:

### A. AniPark Çerçeve Yapısı (Framing)
İstemcinin TCP soketlerinde (`8000`, `2270`, `2271`) konuştuğu protokol ProudNet değil, AniPark özel çerçevesidir:
- **Bayt 0:** Her zaman `0x32` olmalıdır (`cmp byte ptr [eax], 0x32` kontrolü `0x00A694B0` adresindedir). `0x32` ile başlamayan paketler istemci tarafından sessizce düşürülür.
- **Bayt 1..2:** Payload uzunluğu (`u16` Little-Endian).
- **Bayt 3:** Paket sıra numarası (`sequence`).
- **Dummy Baytlar:** Uzunluk tek/çift durumuna göre AniPark dummy padding baytları ekler (`remove_dummy` fonksiyonu kullanılır).
- **Şifreleme:** Payload, XOR tabanlı dinamik oturum anahtarıyla şifrelenir (`decrypt_payload` / `encrypt_payload`).

### B. Opcode Karıştırma (Scrambling)
Paket başlığındaki 4 baytlık opcode doğrudan `(main, sub)` değildir; lineer çarpanla karıştırılır:
- Formül: `(main << 16) | sub` kombinasyonu `0xA7F0753B` sabitiyle çarpılır.
- Kodda `scramble_opcode(main, sub)` ve `descramble_opcode(dword)` fonksiyonları kullanılır.

### C. 217 Baytlık (`0xD9`) Kart Kayıt Stride'ı (Opcode 8, 1)
- İstemci fonksiyonu `sub_A5C5F0` (`0x00A5C5F0`), gelen (8, 1) paketindeki kartları `0xD9` (217 bayt) adımlarla döngüye alır.
- Kaydın **+8. baytındaki** `card_data_id`, istemcinin `[root+0x20] + 0x2BC` adresindeki Card Catalog RB-Tree'sinde aranır (`sub_476C40`).
- **Kritik:** Eğer `card_data_id` katalogda yoksa veya NULL ise, istemci o kartı atlar; eğer ilk 11 silüet kartları bulunamazsa saha simsiyah/boş kalır!
- **RB-Tree Crash Kuralı:** Aynı (card_id, season) anahtarına sahip kayıtlar ikinci kez gönderilirse RB-Tree bozulur ve istemci `EIP 0x8BD74A` adresinde Access Violation (çökme) yaşar! Bu yüzden `send_card_batch` deduplication bayrağı taşır; ilk gönderimden sonraki tüm (8, 1) taleplerine `count = 0` (11 baytlık minimal ACK) dönülür.

### D. Türkiye Süper Ligi ve Kulüp Kodları (2013)
`TeamBook_Server.vlcache` ve `Translation_6_PlayersAndTeams_TR.txt` doğrulanmış veriler:
- `71301`: Fenerbahçe (FYB)
- `71302`: Galatasaray (KOJ)
- `71303`: Beşiktaş (DEG)
- `71304`: Trabzonspor (NLS)
- `71305`: Bursaspor (WCR)
- `71306`: Kayserispor (NHA)
- `71307`: Gaziantepspor (SFA)
- `71308`: Gençlerbirliği (WOA)
- `71309`: Kasımpaşa (STI)
- `71310`: Sivasspor (AWA)

Tüm bu kulüplerin 11 asil ve 5 yedek futbolcusunun kart ID'leri `crates/server/src/starter_rosters.rs` dosyasında eksiksiz ve doğrulanmış olarak mevcuttur.

### E. EditTeamPane Aktivasyonu (100, 15)
- İstemci `0x00A75750` adresindeki handler:
  - `payload[9]`: Diziliş ID (`formation`, örn: 1 = 4-4-2)
  - `payload[10]`: Taktik ID (`tactic`, örn: 1)
  - `payload[11]`: Slot ID (`slot`, örn: 1)
- Bu baytlar okunduktan sonra `EditTeamPane` nesnesi üzerindeki `0xbeb060` fonksiyonu çağrılır ve kadro sahaya dizilir.

---

## 5. MÜHENDİSLİK KURALLARI (HALEEFE NOTLAR)

1. **ASLA TAHMİN YAPMA (NO GUESSWORK):**
   Goley istemcisi en ufak bayt uyumsuzluğunda ya sessizce takılır (`silent return`) ya da bellek erişim hatası (`0xC0000005`) verir. Bir paketin boyutunu, bayt ofsetini veya alanını değiştirmeden önce mutlaka `C:\Users\mdn\AppData\Local\Temp\goley-unpacked.dump` üzerinde Capstone ile disassembly yap veya Python ile belleği doğrula.
2. **KOD DERLEME VE TEST DİSİPLİNİ:**
   Rust projesi üzerinde işlem yaparken her zaman kök manifest yolunu kullan:
   ```powershell
   # Kontrol
   cargo check --manifest-path "D:\goley\goley-reverse(takım paketi açılıyor)\Gemini\goley-server\Cargo.toml" --bin goley-server

   # Testler (Tüm 30 test geçmelidir)
   cargo test --manifest-path "D:\goley\goley-reverse(takım paketi açılıyor)\Gemini\goley-server\Cargo.toml" --lib

   # Release Derleme
   cargo build --release --manifest-path "D:\goley\goley-reverse(takım paketi açılıyor)\Gemini\goley-server\Cargo.toml" --bin goley-server
   ```
3. **BINARY DAĞITIMI ZORUNLULUĞU:**
   `cargo build --release` tamamlandığında üretilen binary mutlaka iki konuma birden kopyalanmalıdır, aksi halde başlatıcı eski sürümü çalıştırır:
   - `D:\goley\goley-reverse(takım paketi açılıyor)\Gemini\goley-server\APP\release\goley-server.exe`
   - `D:\goley\goley-reverse(takım paketi açılıyor)\Gemini\goley-server\APP\CALENTON\release\goley-server.exe`
4. **YEREL AI AJAN DELEGASYONU (PATRON / TAŞERON ÇALIŞMA):**
   Büyük refactoring, veri çıkarma veya şablon kod işlerinde yerel `claude-code-delegate` aracını (`delegate.py`) kullan. Model rotasyonunu `http://127.0.0.1:8082` (FCC proxy) otomatik yapar.
5. **GÜNLÜK VE TEST BAŞLATMA:**
   Sunucu ve istemciyi test etmek için kök dizindeki `D:\goley\OYUNU_BASLAT.bat` çalıştırılır. Bu betik yönetici yetkisiyle `goley-boot.exe` üzerinden Themida unpack, GameGuard bypass ve ağ yönlendirmesini tek adımda yapar.

---

## 6. GELECEK GELİŞTİRME ADIMLARI (ROADMAP)

Projenin bir sonraki aşamalarında odaklanılacak öncelikli maddeler:
1. **Battle Relay (Port 20260) - Maç Motoru:**
   - İki oyuncu odada "Başlat" dediğinde `(107, 0)` ile başlayan maçın Battle Relay üzerinden UDP paket senkronizasyonu.
   - P2P el sıkışması (`ProudNet 0x5713`), top fiziği ve oyuncu pozisyon güncellemeleri.
2. **Mağaza (Shop) & Paket Satın Alımı:**
   - Lobi içindeki market sekmesinden paket satın alma (`(25, 0)` / `(25, 1)`) ve JoyPara/Altın düşümü.
3. **Maç Sonu Ödülleri:**
   - Maç bittiğinde oyuncuya Altın, JoyPara ve Menajer EXP kazandıran sonuç ekranı paketleri.

---
*Son Güncelleme: 18 Kasım 2026 — Antigravity Lead Architect*
