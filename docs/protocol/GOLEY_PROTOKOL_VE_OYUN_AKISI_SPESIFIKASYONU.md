# GOLEY PROTOKOL VE OYUN AKIŞI TEKNİK SPESİFİKASYONU
**Sürüm:** 1.0.0 (Master Clean-Room Specification)  
**Tarih:** 14 Kasım 2026  
**Hedef Kitle:** Goley Sunucu Geliştirici Ajanları ve Sistem Mimarları  
**Kapsam:** AniPark Ağ Protokolü, ProudNet P2P/Relay Mimarisi, Takım Kurma Sihirbazı, Lobi Döngüsü, Maç Başlatma ve Hata Çözüm Kütüphanesi  

---

## 1. MİMARİ GENEL BAKIŞ VE TOPOLOJİ

Goley (차구차구 / Chagu Chagu), 2013-2016 yılları arasında Netmarble / CJ E&M / AniPark tarafından geliştirilmiş chibi tarzı bir çevrimiçi futbol oyunudur. İstemcisi (`BinaryTr.bin` / `BinaryTr.exe`) 32-bit Win32 mimarisinde olup **Gamebryo 2.3** 3D grafik motoru, AniPark'ın tescilli **Volante** paketleme/arşiv motoru (`.VLD`/`.VLH`), **Themida 2.x** paketleyicisi ve **nProtect GameGuard** anti-hile yazılımı ile korunmaktadır.

### 1.1 Hibrit Ağ Modeli
Goley tek tip bir ağ protokolü kullanmaz. İki farklı ağ katmanının hibrit birleşimidir:
1. **AniPark Tescilli Protokolü:** Auth Gate (`:8000`), Entry / Login (`:2270`) ve Lobby (`:2271`) üzerinde kullanılır. Özel 0x32 magic'li çerçeveleme, dinamik dummy-byte araya sokma, flat table XOR tabanlı akış şifrelemesi ve modüler ters çarpanlı opcode karıştırma (scramble) içerir.
2. **ProudNet Middleware (Nettention):** Battle / P2P Maç ve Relay (`:2272` veya orijinal `:20260`) üzerinde çalışır. `0x5713` magic'li, RSA-2048/OAEP anahtar değişimi, AES-128-ECB şifreleme ve P2P mesh / Relay fallback mimarisine sahiptir.

```
+---------------------------------------------------------------------------------------------------+
|                                      GOLEY AĞ TOPOLOJİSİ                                          |
+---------------------------------------------------------------------------------------------------+
|                                                                                                   |
|  [ İSTEMCİ: BinaryTr.bin ]                                                                        |
|       |                                                                                           |
|       |-- (1) HTTP Launcher / Patch (Port 80 / 8080)                                              |
|       |       - MSHTML Launcher & HashV2.VLL / PatchInfo.bin                                      |
|       |                                                                                           |
|       |-- (2) AniPark Auth Gate (TCP Port 8000)                                                   |
|       |       - Magic 0x32, "RealMadrid" Cipher                                                   |
|       |       - Auth Handshake: (0,0) -> (0,1) LOGIN-OK -> (11,0) Token Dağıtımı                  |
|       |                                                                                           |
|       |-- (3) AniPark Entry Server (TCP Port 2270)                                                |
|       |       - Magic 0x32, Opcode Scramble (0xAAF29BF3)                                          |
|       |       - Karakter / Takım Kontrolü (0,9) CreateTeamPane                                    |
|       |       - 4 Adımlı Takım Kurma Sihirbazı:                                                   |
|       |           Adım 1: İsim Seçimi & Doğrulama (5,0)                                           |
|       |           Adım 2: Takım / Kulüp Seçimi (5,1)                                              |
|       |           Adım 3: Deste Açma (5,2) / (22,7) / (27,0)                                      |
|       |           Adım 4: Başlatma & Onay (5,3)                                                   |
|       |       - Kart Kütüphanesi Enjeksiyonu (8,1) [16 Kart Trim Kuralı]                          |
|       |       - State Transition OK (0,1) -> Lobiye Geçiş                                         |
|       |                                                                                           |
|       |-- (4) AniPark Lobby Server (TCP Port 2271)                                                |
|       |       - Magic 0x32, Lobi Burst Verileri (Paket 31-46)                                     |
|       |       - Oda Listesi, Oda Kurma (C2S 3004 / S2C 4020), Sohbet (3003)                       |
|       |       - GameRoomPane Yönetimi & Maç Başlatma Hazırlığı                                    |
|       |                                                                                           |
|       +-- (5) ProudNet Battle & Relay Server (TCP / UDP Port 2272 - Orijinal: 20260)              |
|               - Magic 0x5713, ProudCore Opcodes (4, 5, 6, 7, 10 Handshake)                        |
|               - Sunucu Orkestralı P2P Mesh (AES Grup Anahtarı Dağıtımı)                           |
|               - Holepunching & Relay Fallback                                                     |
|               - C2S 5000+ / S2C 6000+ / C2C 7000+ RMI Maç Simülasyonu                             |
|                                                                                                   |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. ANIPARK TAŞIMA VE ŞİFRELEME PROTOKOLÜ (Port 8000, 2270, 2271)

### 2.1 Çerçeve Yapısı (Framing)
Her AniPark paketi tam olarak `0x32` sihirli baytı ile başlar. İstemci kodunda (`0x00A694B0` ve `sub_A69DF0`), `0x32` ile başlamayan paketler sessizce çöpe atılır (silently dropped) ve bağlantı askıya alınır.

```
+------------+--------------------+----------------+--------------------------------------+
| Ofset      | Boyut              | Tip            | Açıklama                             |
+------------+--------------------+----------------+--------------------------------------+
| 0x00       | 1 Bayt             | uint8          | Magic Baytı: 0x32                    |
| 0x01..0x02 | 2 Bayt             | uint16 LE      | Payload Wire Length (Dummy dahil)    |
| 0x03       | 1 Bayt             | uint8          | Paket Sıra Numarası (Sequence `seq`)  |
| 0x04..     | `wire_len` Bayt    | Bayt Dizisi    | Şifreli ve Dummy Eklenmiş Veri Gövdesi|
+------------+--------------------+----------------+--------------------------------------+
```

### 2.2 Dummy Bayt Mekanizması ve `sub_a6a4b0`
AniPark protokolü paket analizini ve DPI (Deep Packet Inspection) sistemlerini engellemek için şifreli gövdenin içine sahte baytlar (`dummy bytes`) enjekte eder.
- Dizin tablosu boyutu: 17 seviye (`0..16`).
- Seviye belirleme fonksiyonu `sub_a6a4b0(wire_len)`:
  - `wire_len` değerine göre 0 ile 16 arasında bir indeks seçer.
- Sabit tablolar:
  - `F856B0: [usize; 17]` -> Kaç blok sahte bayt ekleneceğini belirler.
  - `F856F8: [[usize; 10]; 17]` -> Gerçek veri parça uzunlukları (`flen`).
  - `F859E8: [[usize; 10]; 17]` -> Sahte bayt uzunlukları (`dlen`).
- **Wire Length Çözümü (Fixed Point):**
  Sunucu bir `plain_len` verisi göndereceğinde, `wire = plain + dummies(wire)` denklemini çözmelidir:
  ```rust
  pub fn wire_len_for(plain_len: usize) -> usize {
      for wire in plain_len..=plain_len + 64 {
          let v4 = sub_a6a4b0(wire);
          let count = F856B0[v4];
          let dummies: usize = F859E8[v4].iter().take(count).sum();
          if wire == plain_len + dummies {
              return wire;
          }
      }
      plain_len
  }
  ```

### 2.3 Şifreleme ve Deşifre Algoritması (`auth.rs`)
Şifreleme simetrik bir XOR dönüşümüdür.
1. **Anahtar:** 40 baytlık ASCII dizesi `b"RealMadridRealMadridRealMadridRealMadrid"`. 10 adet 32-bit dword (`key_dwords`) olarak kullanılır.
2. **Flat Table:** 10 özel matematiksel projeksiyon fonksiyonundan üretilen 2560 girişli `[u8; 4]` tablosu.
3. **Şifre Çözme Sırası (C2S):**
   - 1. Adım: Tüm veriyi `table[seq % table.len()]` ile XOR'la.
   - 2. Adım: Her 10 baytlık blok için `b != (seq & 0xFF)` ise `table[b & 0xFF]` ile XOR'la.
   - 3. Adım: Tüm veriyi 4 baytlık adımlarla `key_dwords[(i / 4) % 10]` ile XOR'la.
4. **Şifreleme Sırası (S2C):**
   - Şifre çözmenin tam tersidir: Önce `key_dwords` ile XOR'lanır, ardından 10 baytlık bloklar `table[b]` ile XOR'lanır, ardından `table[seq]` ile XOR'lanır ve son olarak `add_dummy` ile sahte baytlar serpiştirilir.

### 2.4 Opcode Karıştırma (Scramble) Matematiği
AniPark paketlerinde opcode'lar açıkça gönderilmez. 32-bit tamsayı çarpımıyla karıştırılır:
- **Client Disassembly Adresi:** `0x00A98A32` (`imul ebx, ebx, 0xAAF29BF3`).
- **Scramble Formülü:**
  $$\text{ScrambledOpcode} = \left((\text{main} \ll 8) \mid \text{sub}\right) \times \mathtt{0xAAF29BF3} \pmod{2^{32}}$$
- **Descramble Formülü:**
  Çarpanın modulo $2^{32}$ altındaki modüler tersi $\mathtt{0xA7F0753B}$'dir:
  $$\text{Raw} = \text{ScrambledOpcode} \times \mathtt{0xA7F0753B} \pmod{2^{32}}$$
  $$\text{main} = (\text{Raw} \ \& \ \mathtt{0xFFFF}) \gg 8, \quad \text{sub} = \text{Raw} \ \& \ \mathtt{0xFF}$$

---

## 3. PROUDNET TAŞIMA VE P2P/RELAY PROTOKOLÜ (Port 2272)

ProudNet (Nettention middleware), maç sırasındaki çok oyunculu senkronizasyonu ve P2P veri akışını yönetir.

### 3.1 Çerçeve Yapısı
```
+------------+--------------------+----------------+--------------------------------------+
| Ofset      | Boyut              | Tip            | Açıklama                             |
+------------+--------------------+----------------+--------------------------------------+
| 0x00..0x01 | 2 Bayt             | uint16 LE      | Magic: 0x5713                        |
| 0x02       | 1 Bayt             | uint8          | Scalar Prefix: 1, 2 veya 4           |
| 0x03..     | 1, 2 veya 4 Bayt   | uint8/16/32 LE | Payload Uzunluğu                     |
| ...        | N Bayt             | Bayt Dizisi    | ProudCore Mesaj Gövdesi              |
+------------+--------------------+----------------+--------------------------------------+
```
*Not: ProudNet TCP çerçevesinde çerçeve düzeyinde sağlama toplamı (checksum) YOKTUR.*

### 3.2 ProudNet El Sıkışma (Handshake) Adımları
```
İSTEMCİ                                                          SUNUCU (:2272)
   |                                                                   |
   | -------------------- TCP SYN / Connect -------------------------> |
   |                                                                   |
   | <--- (Opcode 4) NotifyServerConnectionHint ---------------------- |
   |      [NetConfigDto + RSA-2048 Public Key (DER format)]            |
   |                                                                   |
   | --- (Opcode 5) NotifyCSEncryptedSessionKey ---------------------> |
   |      [RSA-2048/OAEP ile şifrelenmiş 128-bit AES Oturum Anahtarı]  |
   |                                                                   |
   | <--- (Opcode 6) NotifyCSSessionKeySuccess ----------------------- |
   |                                                                   |
   | --- (Opcode 7) NotifyServerConnectionRequestData ---------------> |
   |      [UserData, Version GUID, InternalNetVersion]                 |
   |                                                                   |
   | <--- (Opcode 10) NotifyServerConnectSuccess --------------------- |
   |      [HostId (genellikle 0x00010002), Version, Assigned IPEndPoint]|
   |                                                                   |
```

### 3.3 Şifreleme ve P2P Relay Mimarisi
1. **Şifreli Güvenilir Mesaj (Opcode 36 - EncryptedReliable):**
   - Şifreleme Modu: `Mode 1` = AES-128-ECB (Padding: None).
   - Plaintext Bloğu Formatı:
     `[PaddingLen: 1B][CRC32: 4B LE][Counter: 2B LE (sadece reliable)][Data: NB][Zero Pad: 16 baytın katına tamamlar]`
2. **P2P Mesh ve Oturum Anahtarı Dağıtımı:**
   - ProudNet'te sunucu maç fizik motorunu çalıştırmaz; maç istemciler arasında P2P olarak oynanır.
   - P2P gruptaki tüm oyuncuların birbirleriyle konuşabilmesi için grup AES anahtarını **sunucu üretir ve üyelere dağıtır**.
   - Sunucu bu anahtara sahip olduğu için tüm P2P maç trafiğini (`C2C 7000+`) man-in-the-middle yapmaya gerek kalmadan deşifre edebilir.
   - Doğrudan UDP iletişimi (holepunching) başarısız olursa, istemciler sunucu üzerinden TCP/UDP Relay moduna geçer.

---

## 4. TAM UÇTAN UCA OYUN AKIŞI VE PROTOKOL DURUM MAKİNESİ

### 4.1 Aşama 1: Auth Gate (`TCP :8000`)
1. İstemci başlatıldığında `:8000` portuna bağlanır.
2. Sunucu (0,0) Cipher-Setup çerçevesini (`"RealMadrid\0"`) gönderir.
3. Sunucu (0,1) LOGIN-OK çerçevesini (`status = 0`, `[ctx+0x200D] = 2`) gönderir.
4. Sunucu `(11,0)` Auth Token yönlendirme çerçevesini gönderir:
   - `plain[15..19] = 1u32.to_le_bytes()` (`auth_token = 1`).
   - Bu değer istemcide `[ctx + 0x2104]` adresine kaydedilir (Bkz: Bölüm 6, Hata 4).
5. İstemci bu bağlantıyı kapatıp Entry portuna (`:2270`) geçer.

### 4.2 Aşama 2: Entry Girişi ve Sihirbaz Kontrolü (`TCP :2270`)
1. İstemci `:2270` portuna bağlanır.
2. Sunucu ilk 1000ms içinde `0x32` sihirli baytını kontrol eder.
3. **El Sıkışma Üçlüsü (Tek Seferlik - `setup_sent`):**
   - S->C `(0,0)`: Cipher-Setup (`"RealMadrid\0"`).
   - S->C `(0,1)`: State Transition / Login OK (`status = 0`).
   - S->C `(0,3)`: Channel Feature Init (`plain[7] = 1`).
4. **Takım Varlık Kontrolü:**
   - Kullanıcının kayıtlı bir takımı yoksa sunucu `(0,9)` `CreateTeamPane` seçici mesajını gönderir (`selector = 1` veya `2`). İstemci 4 adımlı Takım Kurma Sihirbazı ekranına girer.

---

### 4.3 Aşama 3: Takım Kurma Sihirbazı (`CreateTeamPane` 4 Adım Akışı)

İstemci içindeki `sub_C18E00` fonksiyonu sihirbazın adım sayacıdır (`pane + 84`).

```
+---------------------------------------------------------------------------------------------------+
|                                  TAKIM KURMA SİHİRBAZI AKIŞI                                      |
+---------------------------------------------------------------------------------------------------+
|                                                                                                   |
|  [ ADIM 1: İSİM BELİRLEME ]                                                                       |
|    1. Kullanıcı adı yazar -> [ Uygunluk ] tıklar.                                                 |
|    2. C->S (5,0) [len=256, action=0]: İsim kontrolü.                                              |
|    3. S->C (5,0) [len=714, selector=1 @ ofset 710]: "Bu isim kullanılabilir" onay popup'ı.         |
|    4. Kullanıcı [ ONAY ] -> [ İleri ] -> [ Evet ] tıklar.                                         |
|    5. C->S (5,0) [len=256, action!=0]: İsim kesinleştirme.                                        |
|    6. S->C (5,0) [len=714, selector=0]: 704B Hub verisi + guard: [payload+162] == [ctx+0x2104]  |
|       ==> sub_C18E00 çağrılır: pane+84 = 2 (ADIM 2'YE GEÇİŞ).                                    |
|                                                                                                   |
|  [ ADIM 2: TAKIM / KULÜP SEÇ ]                                                                    |
|    1. Sunucu S->C 5x582B başlangıç lig kayıtlarını (session+0xADC) yükler.                        |
|    2. Kullanıcı ligden bir kulüp seçer (Örn: Beşiktaş / Dark Eagles).                             |
|    3. C->S (5,1) [len=16]: Kulüp seçim onayı.                                                     |
|    4. S->C (5,1) [len=714, status=0 @ ofset 711]:                                                 |
|       - payload+168 (0xA8) -> session+0x362C içine 1-based Lig İndeksi yazılır.                   |
|       ==> sub_C18E00 çağrılır: pane+84 = 3 (ADIM 3'E GEÇİŞ).                                    |
|                                                                                                   |
|  [ ADIM 3: DESTENİ AÇ ]                                                                           |
|    1. Ekranda "Türkiye Ligi Paketi" 3D kutusu belirir (1 EM + 1 TD + 16 Oyuncu = 18 Kart).        |
|    2. C->S (5,2) Başlangıç destesi talebi.                                                        |
|    3. Sunucu kart envanter yanıtlarını gönderir:                                                  |
|       - S->C (22,7): 11x28B Kart Açılış Görseli (CardBookPane / sub_A75A60).                      |
|       - S->C (27,0): 11x15B Kart Yuva Envanteri (gameCtx+0x2C+0x44EC / sub_A75340).               |
|    4. Kullanıcı pakete tıklar (GFx OnPackOpen olayı).                                             |
|       ==> sub_C18E00 çağrılır: pane+84 = 4 (ADIM 4'E GEÇİŞ).                                    |
|                                                                                                   |
|  [ ADIM 4: BAŞLAT ]                                                                               |
|    1. "Takımınızı oluşturmayı başardınız!" ekranı.                                                |
|    2. Renderer yan etkileri: [ctx+8468] = 0x10000, [pane+102] = 1.                                |
|    3. Kullanıcı [ İleri ] tıklar -> C->S (5,3) Gönderilir.                                       |
|    4. Sunucu S->C (0,1) State Transition OK (status=0) yanıtı verir.                              |
|       ==> İstemci 2270'ten ayrılır ve Lobiye (2271) geçer.                                        |
|                                                                                                   |
+---------------------------------------------------------------------------------------------------+
```

---

### 4.4 Aşama 4: Starter Kart Batch'i `(8,1)` ve Bellek RB-Tree Eşleşmesi

İstemcinin kadro ekranında (`EditTeamPane`) oyuncu kartlarının siyah siluet olarak kalmaması için `(8,1)` kart batch mesajı hayati önem taşır.

#### A. Paket Yapısı
```
[Scramble(8,1): 4B][Flag: 1B][Pad: 5B][Count: 1B][N × 217B Kayıt]
```
- `Flag = 0`: Normal ekleme (Bit bayrağı: `gameCtx+0x2114 |= 1`).
- `Flag = 1`: `sub_A7E500` yükleme yolu (kartlar yüklendi bayrağını atlar). Sunucu mutlaka `Flag = 0` kullanmalıdır.
- `Count`: Gönderilen kart adedi. **Kritik kural: Maksimum 16 kart!**

#### B. 217-Byte Kart Kaydı Bellek Haritası
- `+0x00`: Card ID (u32 LE)
- `+0x04`: Season (u32 LE, varsayılan 2013)
- `+0x08`: Card Data ID (`cdd`) (u32 LE) -> **Kataloğu açan anahtar!**
- `+0xED..+0x145`: İlk 11 oyuncu saha koordinat/çiftleri (11 × 8B = 88B).
- `+0x145..`: Yedek kulübesi yuvaları (5 × 8B + boş yuvalar).

#### C. Türk 2002 Dünya Kupası Başlangıç Kadrosu `cdd` Eşleme Tablosu
İstemci oyuncu yüzünü ve ismini metin baytlarından değil, `cdd` numarasını kendi iç kataloğunda aratarak (`sub_C1638A`) çeker:

| Player ID (`pid`) | Card Data ID (`cdd`) | Futbolcu Adı / Pozisyon | Bellek RB-Tree Düğümü (`t==2`) |
| :--- | :--- | :--- | :--- |
| **32202** | `102933081` | TUGAY (Stoper) | `0x144D8160` |
| **32203** | `102933091` | HAKAN ŞÜKÜR (Forvet) | `0x144D8AF0` |
| **32204** | `102933100` | YILDIRAY BAŞTÜRK (O.Saha)| `0x144D8238` |
| **32205** | `102933110` | HASAN ŞAŞ (Kanat) | `0x144D8DC0` |
| **32206** | `102933120` | ÖMER ÇATKIÇ (Kaleci - GK)| *Katalogda özel kayıt* |
| **32207** | `102933131` | MUZZY İZZET (O.Saha) | `0x144D8E08` |
| **32208** | `102933141` | TAYFUR HAVUTÇU (Ön Libero)| `0x144D9168` |
| **32209** | `102933160` | ÜMİT ÖZAT (Sol Bek) | `0x144D8820` |
| **32210** | `102933170` | İLHAN MANSIZ (Forvet) | `0x144D8BC8` |
| **32211** | `102933181` | ERGÜN PENBE (Sol Kanat) | `0x144D8310` |
| **32212** | `102933190` | ABDULLAH ERCAN (Sol Bek)| `0x144D88F8` |
| **32213** | `102933200` | HAKAN ÜNSAL (Sol Bek) | `0x144D8088` |
| **32214** | `102933220` | ÜMİT DAVALA (Sağ Kanat)| `0x144D8F70` |
| **32215** | `102933230` | ZAFER ÖZGÜLTEKİN (Kaleci)| `0x144D8C58` |

#### D. Katalog Kapısı ve Bouncer (`0xA5C5F0`)
İstemci belleğinde `session + 0x3500` adresinde bir Red-Black Tree (RB-tree) yer alır. Bir kart batch'i geldiğinde `0xA5C5F0` şu denetimi yapar:
1. `record[8]` içindeki `cdd` değerini alır.
2. `gd + 0x2BC` (global veri kataloğu) içinde `map::find(cdd)` çağrılır.
3. Iterator son sentinele (`gd + 0x2C0`) eşitse, **kart ağaca sokulmaz ve sessizce elenir**.
4. Bulunursa `0x441060` ile `session + 0x3500` ağacına eklenir.

---

### 4.5 Aşama 5: Lobi Sunucusu (`TCP :2271`) ve Lobi Burst Verileri

Kullanıcı lobiye geçtiğinde `:2271` portuna bağlanır. İstemci hazır duruma geçebilmek için sunucudan seri halinde lobi yapılandırma paketlerini bekler:

| Paket Sabiti | Opcode (Main, Sub) | Boyut | Açıklama |
| :--- | :--- | :--- | :--- |
| `PKT_31_CHANNEL_OPT` | (0, 6) | 41 B | Kanal Seçenekleri, Tuş Atamaları (WASD/EQZC) |
| `PKT_32_CARD_BATCH` | (8, 1) | Değişken | Lobi Kart Kütüphanesi Senkronizasyonu |
| `PKT_33_CARD_8_4` | (8, 4) | 72 B | Ekip / Kart Detay Güncellemesi |
| `PKT_34_CARD_8_6` | (8, 6) | 642 B | Kart Yuva ve Pozisyon Dağılımları |
| `PKT_35_MULTI_LEAGUE` | (7, 0) | 2914 B | Çoklu Lig Kayıtları (5 slot × 582 bayt) |
| `PKT_36_LEAGUE_CLUBS` | (5, 4) | 1279 B | Lig Kulüpleri Listesi (5 lig × 255 bayt) |
| `PKT_37_PLAYER_SUMMARY`| (5, 5) | 82 B | Oyuncu Puan Özeti (PlayerPoint = 100) |
| `PKT_38_GAME_103_2` | (103, 2) | 16 B | Lobi Ses Efekti Bildirimi |
| `PKT_39_GAME_103_10` | (103, 10)| 16 B | Oyun Durum Bayrağı (`gameCtx+0x211E`) |
| `PKT_40..45_CHANNEL` | (105, 0) | 28 B | Kanal 0-5 Messenger / Sohbet Durumları |
| `PKT_46_MATCH_ROOM` | (107, 0) | 48 B | `GameRoomPane` Maç Odası Kurulum İtişi |

#### Lobi Mesajlaşma ve Oda Yönetimi (C2S 3000+ / S2C 4000+)
- **Sohbet (Chat):** C2S `3003` -> S2C broadcast. Metin UTF-16LE, kart bağlantıları özel etiketle (`[Ender / 11 RONALDO (Tıkla)]`).
- **Oda Listesi:** C2S `3001` -> S2C `4001` (Aktif odalar, oyuncu sayıları, harita, maç süresi).
- **Oda Kurma:** C2S `3004` (`RequestCreateGameRoom`) -> S2C `4020` (`GotoGameRoom`).
- **Odaya Girme:** C2S `3005` (`RequestJoinGameRoom`) -> S2C `4020`.

---

### 4.6 Aşama 6: Maç Odası (`GameRoomPane`) ve Maç Başlatma Dağıtıcısı (`sub_A867C0`)

#### A. Maç Parametreleri Bloğu (`gameCtx + 0x2C`)
İstemci maça geçmeden önce tüm parametreleri `gameCtx + 0x2C` altındaki özel yapıya yazar:

```
+------------+--------+-----------+----------------+------------------------------------------+
| Ofset      | Boyut  | Veri Tipi | Alan Adı       | Değer / Açıklama                         |
+------------+--------+-----------+----------------+------------------------------------------+
| +0xC9      | 1 Byte | uint8     | bMatchReady    | Maç Hazır Bayrağı (1 = Hazır, Sahneye Geç)|
| +0xCC      | 4 Byte | uint32    | dwHomeClubId   | Ev Sahibi Kulüp ID (Örn: 1001 Real Madrid)|
| +0xD0      | 4 Byte | uint32    | dwAwayClubId   | Deplasman Kulüp ID (Örn: 2001 Barcelona) |
| +0xD4      | 4 Byte | uint32    | dwStadiumId    | Stadyum ID (1 = Standart Çim Saha)       |
| +0xD8      | 4 Byte | uint32    | dwWeatherId    | Hava Durumu (0 = Açık / Güneşli)         |
| +0xE0      | 4 Byte | uint32    | dwDuration     | Maç Süresi (Dakika, varsayılan 3 veya 5) |
| +0xE4      | 4 Byte | uint32    | dwDifficulty   | AI Bot Zorluğu (1 = Normal Bot)          |
| +0xE8      | 4 Byte | uint32    | dwBallId       | Futbol Topu Modeli (1 = Klasik)          |
| +0xEC      | 4 Byte | uint32    | dwCameraId     | Kamera Açısı (1 = TV Yayını)             |
+------------+--------+-----------+----------------+------------------------------------------+
```
*(Dikkat: `+0xDC` / 220 ofseti boşluktur, atlanır!)*

#### B. `sub_A867C0` (Opcode 107, 0) Şubeleri:
- **Case 1 (S2C Maç Kurulumu):** `[ecx + 0x0C]` ile `[ecx + 0x28]` arasındaki 8 dword'ü doğrudan yukarıdaki tabloya yazar. `+0xC9` baytını `1` yapar, `PlayTutorialPane` veya `GameRoomPane` yükleyicisini (`sub_CD9340`) çağırır.
- **Case 2 (C2S Yankısı / Başlatma Tetiği):** `sub_A7E240` fonksiyonunu çağırır. 40 baytlık C2S `(107,0)` başlatma paketini sunucuya fırlatır.

---

## 5. TÜM OPCODOLAR VE MESAJ FORMATLARI KATALOĞU

### 5.1 AniPark Port 2270 / 2271 Mesaj Kataloğu

| Opcode (M, S) | Ham Scrambled Dword | Yön | Boyut | İstemci İşleyicisi | İşlevi |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **(0, 0)** | `0x00000000` | S<->C | 28-36 B | `sub_A907C0` | Şifreleme El Sıkışması (`"RealMadrid\0"`) |
| **(0, 1)** | `0xAAF29BF3` | S2C | 32 B | `sub_A90670` | Durum Başarılı (`status = 0`, `ctx+0x200D = 2`) |
| **(0, 3)** | `0x00D7D3D9` | S2C | 28-36 B | `sub_A90670` | Kanal ve Sunucu Özellik Başlatma |
| **(0, 5)** | `0x56BE0BCF` | C2S | 16 B | `sub_A754A0` | P2P Peer Endpoint Onayı |
| **(0, 6)** | `0xAF04BF62` | S2C | 41 B | `sub_A90670` | Tuş Kombinasyonları ve Kanal Seçenekleri |
| **(0, 9)** | `0xAF04BF62` | S2C | 716 B | `sub_A876C0` | Panel Seçici (`CreateTeamPane` tetiği) |
| **(3, 4)** | `0x2CD1115C` | S<->C | 1044 B | `sub_A76840` | Turnuva Kayıtları (5 slot × 208 bayt) |
| **(5, 0)** | `0x07464DFB` | C2S/S2C| 256/714B| `sub_A92590` | İsim Uygunluk ve Takım Onay Mesajı |
| **(5, 1)** | `0xB238E9EE` | C2S/S2C| 16/714 B| `sub_A923F0` | Takım Seçim Onayı ve Başlangıç Ligleri |
| **(5, 2)** | `0x5D2B85E1` | C<->S | 582 B | `sub_A8FCF0` | Başlangıç Paketi Dağıtımı |
| **(5, 3)** | `0x081E21D4` | C<->S | 709 B | `sub_A86B60` | Oyuncu Hub Verisi Yankısı |
| **(5, 4)** | `0xB310BDC7` | S2C | 1279 B | `sub_A75110` | Lig Kulüpleri (5 × 255 bayt) |
| **(5, 5)** | `0x5E0359BA` | S2C | 82 B | `sub_A76CC0` | Oyuncu Özet Puanı (PlayerPoint) |
| **(7, 0)** | `0x2C64944E` | S2C | 2914 B | `sub_A8A990` | Çoklu Lig Kayıtları (5 × 582 bayt) |
| **(8, 1)** | `0xE4CE349D` | C2S/S2C| 3483 B | `sub_A5C5F0` | Başlangıç Kart Batch'i (RB-Tree Yükleme) |
| **(8, 4)** | `0xEC6FA9D8` | S2C | 72 B | `sub_A80580` | Kart Güncelleme Kaydı |
| **(8, 6)** | `0x7ED61F13` | S2C | 642 B | `sub_A80580` | Kart Slot Haritası |
| **(17, 0)** | `0xBA3B604A` | S2C | 16 B | `sub_A76AC0` | Sosyal / Arkadaş Çevrimiçi Bildirimi |
| **(22, 7)** | `0x6F8A809D` | S2C | 316 B | `sub_A75A60` | Kart Açılış Görseli (11 × 28 bayt) |
| **(27, 0)** | `0x32352B3A` | S2C | 173 B | `sub_A75340` | Kart Envanteri (11 × 15 bayt yuva) |
| **(103, 2)** | `0x9E758988` | S2C | 16 B | `sub_A7FFC0` | Oyun İçi Ses Efekti |
| **(103, 10)**| `0x755F3770` | S2C | 16 B | `sub_A7FFC0` | Oyun Durumu Bayrağı (`gameCtx+0x211E`) |
| **(105, 0)** | `0xE868858A` | S2C | 28 B | `sub_A892F0` | Kanal / Sohbet Durumu (0=Atla) |
| **(107, 0)** | `0xC84D7DBA` | C2S/S2C| 40/48 B | `sub_A867C0` | Maç / Oda Kurulum Parametreleri Dağıtımı |

---

## 6. KRİTİK HATALAR, TUZAKLAR VE KANITLANMIŞ ÇÖZÜMLERİ

Bu bölüm, tersine mühendislik sürecinde günlerce sistemleri kilitleyen, bellek dökümlerinden ve canlı testlerden çıkarılan kritik çözümleri belgeler.

### 6.1 Hata 1: EIP 0x8BD74A Vtable Çökmesi (Access Violation)
- **Semptom:** İstemci sihirbazın 4. adımını tamamlayıp `(5,3)` gönderdikten yaklaşık 0.4 saniye sonra `0x008BD74A` adresinde `STATUS_ACCESS_VIOLATION` vererek çöker. Hemen ardından `:8277` portuna BugTrap XML raporu göndermeye çalışıp kapanır.
- **Kök Neden:** Sunucu `(0,1)` State Transition OK mesajını gönderdikten hemen sonra istemci istemeden kendiliğinden bir `(8,1)` kart paketi (unsolicited co-send) basarsa; istemci bu paketi alınca 0.4 saniye gecikmeli çalışan bir asenkron callback kurar. `(0,1)` sonrasındaki durumda bu callback bozulmuş bir vtable yuvasına (`0x8BD74A` -> heap frame -> `BinaryTr+0x55F8D0`) zıplar ve boş belleği çalıştırmaya kalkar.
- **Kesin Çözüm:** 
  1. `(0,1)` State Transition mesajı **ASLA** peşinde zorla bir `(8,1)` ile birlikte gönderilmemelidir (`transition_only = true`).
  2. `(8,1)` kart batch'i yalnızca ve yalnızca istemci kendisi talep ettiğinde gönderilmelidir.
  3. `send_card_batch` fonksiyonunda `cards_delivered` bayrağı tutulmalı; kartlar bir kere yollandıktan sonra istemcinin sonraki `(8,1)` isteklerine **`count = 0` içeren minimal onay** (`flag = 0`, `count = 0`, 11 bayt) dönülmelidir!

### 6.2 Hata 2: RB-Tree Çift Ekleme Bozulması (`session + 0x3500`)
- **Semptom:** İstemci canlı bellek taramalarında kartların ağaca girdiği görülür fakat kısa süre sonra ağaç yapısı bozulup çöker.
- **Kök Neden:** `sub_A5C5F0` bouncer'ı `(card_id, season)` çiftini anahtar olarak kullanır. Eğer sunucu aynı 16 kartlık diziyi ~16 ms arayla hem ilk açılışta hem de lobi burst'ünde tekrar yollarsa ağaç kendi düğümlerini silip yeniden eklerken heap çakışması yaşar.
- **Kesin Çözüm:** Server tarafında `cards_delivered: &mut bool` guard'ı uygulanmalıdır. İlk teslimat tam batch (16 kart), sonrakiler kesinlikle boş ack (`count = 0`) olmalıdır.

### 6.3 Hata 3: 0x01 State Transition Sonrası 2271 Lobiye Geçiş Tetiği
- **Semptom:** Sunucu sihirbaz bitti sanıp `:2270` TCP soketini kendisi kapatırsa (`close()`), istemci bunu ağ kopması sanarak *"İnternet bağlantınız kesildi"* penceresi açar ve lobiye asla bağlanmaz.
- **Kök Neden:** Geçişi sunucu soketi kapatarak tetikleyemez. Soket istemci tarafından kapatılmalıdır.
- **Kesin Çözüm:** Sunucu `(0,1)` yanıtını verdikten sonra `:2270` soketini açık tutmalı ve istemcinin kendi iradesiyle `FIN/EOF` yollamasını beklemelidir. İstemci `gameCtx+0x200D = 2` ve `gameCtx+0x211D = 0` değerlerini gördüğünde 2270'i usulce kapatıp kendisi `:2271` lobi portuna bağlanır.

### 6.4 Hata 4: `[ctx+0x2104]` "Oluşturulan takım bilgisi uyuşmuyor" Guard'ı
- **Semptom:** Takım ismi yazılıp "Evet" dendiğinde istemcide sarı ünlemle *"Oluşturulan takım bilgisi uyuşmuyor"* popup'ı (`Popup 43 / 0x272B`) çıkar ve Adım 2'ye geçilemez.
- **Kök Neden:** `sub_A92590` (@ `0x00A925ED`) içindeki şu montaj kontrolüdür:
  ```asm
  mov ecx, [edx+2104h]   ; ctx+0x2104 içindeki token
  cmp ecx, [eax+0A2h]    ; sunucu yanıtındaki ofset 162
  jz  loc_A92614         ; eşitse sihirbazı ilerlet
  ```
  Auth `:8000` sunucusunun `(11,0)` paketiyle `ctx+0x2104` adresine yazdığı `auth_token` (değeri `1`), Entry sunucusunun `(5,0)` yanıtındaki 162. baytta (`0xA2`) sıfır (`0`) olarak gittiği için kontrol başarısız olmuştur.
- **Kesin Çözüm:** `teams.rs` / `entry.rs` içinde `(5,0)` selector=0 yanıtı hazırlanırken:
  ```rust
  plain[162..166].copy_from_slice(&1u32.to_le_bytes()); // auth_token = 1
  ```
  yazılmalıdır. Bu sayede `1 == 1` eşleşir, `sub_C18E00` tetiklenir ve sihirbaz Adım 2'ye geçer.

### 6.5 Hata 5: 12 KB Paket Boyut Sınırı ve Siluet Kartlar
- **Semptom:** Sunucu orijinal veritabanındaki tüm kartları (12 KB) tek bir `(8,1)` paketinde yolladığında istemci paketi okumayı reddeder ve 0.5 saniye sonra bağlantıyı kapatır. Paket 10 karta düşürüldüğünde ise sahada oyuncuların yüzleri yerine siyah siluetler çıkar.
- **Kök Neden:** İstemcinin TCP tampon alım bütçesi tek pakette ~3.6 KB ile sınırlıdır (en fazla 16 kart). 10 karta kırpıldığında ise batch'in sonundaki as oyuncular budanmış olur; eksik bir tek kart tüm sahanın `jump 0x00C167F9` üzerinden siluet çizilmesine yol açar.
- **Kesin Çözüm (16 Kart Kuralı):**
  Batch tam olarak 16 kayda kırpılmalıdır (`plain_len = 3483 bayt`):
  - 1 Adet Kulüp Amblem Kartı (`cdd = 102933081`, slot 13)
  - 1 Adet Teknik Direktör Kartı (`cdd = 102933081`, slot 12)
  - 14 Adet Türk Futbolcu Kartı (`32202..32215`, Bölüm 4.4 tablosundaki cdd'ler ile).

### 6.6 Hata 6: GameGuard Kernel Driver ve Modern Windows (DSE) Uyumluluğu
- **Semptom:** İstemci modern Windows 10/11 sistemlerde başlatıldığında GameGuard sürücüsü (`GameMon.des`) DSE (Driver Signature Enforcement) engeline takılır; istemci açılış splash ekranında sonsuza kadar donar veya `BinaryTr.bin+0x4ba17d` adresinde `ExitProcess(0)` çağırarak kendini kapatır.
- **Kesin Çözüm:** İstemci binary'sine bellek üzerinde iki adet bayt yaması uygulanmalıdır (`patches.toml`):
  1. `RVA 0x009374DB`: `81 FE 55 07 00 00` (`cmp esi, 0x755`) -> `81 FE 7C 01 00 00` (`cmp esi, 0x17C`). GameGuard statü 380 (updater unavailable) kodunu geçerli kabul ettirir.
  2. `RVA 0x0093BB67`: İlk periyodik sorgudaki `0x262` hata kodunu `0x0` (başarılı) olarak döndürür ve Error99 dialogunun açılmasını engeller.

---

## 7. YOL B: CLIENT-SIDE DIRECT-TO-MATCH (DOĞRUDAN MAÇA ATLAYIŞ)

Hiçbir sunucuya bağlanmadan, lobi ve giriş ekranlarını tamamen atlayarak istemciyi doğrudan stadyuma fırlatmak isteyen test ajanları için tersine mühendislikle kanıtlanmış kanca (hook) yöntemi:

### 7.1 Çalışma Mekanizması
1. İstemci başlatılır ve Themida açıldıktan sonra (late-inject ~3000ms) `goley_shim.dll` devreye girer.
2. `gameCtx + 0x2C` bloğuna yukarıdaki Bölüm 4.6 tablosundaki maç parametreleri yazılır.
3. `*(gameCtx + 0x2C + 0xC9) = 1` yapılarak maç hazır bayrağı dikilir.
4. `sub_A867C0` fonksiyonu (RVA `0x6867C0`) Şube 1 çağrılarak Gamebryo motoru doğrudan `LoadingScene` durumuna geçirilir.

```rust
// match_injector.rs — Doğrudan Maça Atlama Kodu
pub unsafe fn force_kickoff_match(game_ctx_ptr: usize) {
    let match_params = (game_ctx_ptr + 0x2C) as *mut u8;

    // 1. Parametreleri yerleştir
    *match_params.add(0xC9) = 1; // bMatchReady
    *(match_params.add(0xCC) as *mut u32) = 1001; // Real Madrid
    *(match_params.add(0xD0) as *mut u32) = 2001; // Barcelona
    *(match_params.add(0xD4) as *mut u32) = 1;    // Standart Stadyum
    *(match_params.add(0xD8) as *mut u32) = 0;    // Açık Hava
    *(match_params.add(0xE0) as *mut u32) = 5;    // 5 Dakika Süre
    *(match_params.add(0xE4) as *mut u32) = 1;    // Normal Bot
    *(match_params.add(0xE8) as *mut u32) = 1;    // Standart Top
    *(match_params.add(0xEC) as *mut u32) = 1;    // TV Kamerası

    // 2. Doğrudan maç başlatıcı fonksiyonu çağır
    let base_addr = 0x00400000;
    let trigger_match: extern "cdecl" fn() = std::mem::transmute(base_addr + 0x6867C0);
    trigger_match();
}
```

---

## 8. SUNUCU GELİŞTİRİCİSİ İÇİN KONTROL LİSTESİ (CHECKLIST)

Bir sunucu ajanı kod yazarken şu değişmez kurallara uymalıdır:

1. [ ] **Frame Kontrolü:** İstemciden gelen her paketin ilk baytının `0x32` olduğunu doğrula; uymayan bayt akışlarını sessizce düşür.
2. [ ] **Fixed-Point Uzunluk:** Yanıt çerçevelerini üretirken `wire_len_for(plain.len())` fonksiyonunu kullan; elle uzunluk tahmin etme.
3. [ ] **Scramble Simetrisi:** İstemciye giden her opcode'u `0xAAF29BF3` ile çarp; gelen opcode'u `0xA7F0753B` ile çöz.
4. [ ] **Token Eşleme:** Auth (11,0) ile dağıtılan token (1), (5,0) yanıtının 162. baytına yazılmalıdır.
5. [ ] **16 Kart Kuralı:** (8,1) kart paketinde asla 16 karttan fazla gönderme (3483 bayt sınırını aşma).
6. [ ] **Deduplication:** İlk (8,1) batch'inden sonraki tüm (8,1) taleplerine `count = 0` boş ack dön.
7. [ ] **Co-Send Yasağı:** (0,1) State Transition sonrasında asla zorla (8,1) gönderme; EIP `0x8BD74A` çökmesini tetiklersin.
8. [ ] **ProudNet P2P:** Maç başladığında sunucu simülasyon yapmaz; oyuncuları mesh'e bağlar, AES anahtarını dağıtır ve gerekirse relay yapar.

---
*Bu doküman Goley Emülatör Projesi'nin kanıtlanmış tersine mühendislik verileriyle hazırlanmıştır.*
