# FAZ E — Kart Havuzu (8,1) Derinleştirme (Statik, IDA)

**Tarih:** 2026-09-12 (gece E)
**Kaynak:** `goley-unpacked-20260910-225945.dump`, base `0x400000`
**Araç:** ida-pro-mcp (canlı debugger yok, x32dbg kullanılmadı)
**Öncül dosya:** `docs/runtime/evidence/2026-09-12-opcode-8-1-static-analysis.md` (E1 için okundu)
**Kural:** Hex / disassembly / decompile alıntısı olmayan satır `unmeasured` işaretlidir.

---

## E1 — Yeniden decompile (derinleştirme temeli)

### E1.1 `sub_A5C5F0` @ `0x00A5C5F0` (measured)

`get_function_by_address(0xA5C5F0)`:

```json
{"address": "0xa5c5f0", "name": "sub_A5C5F0", "size": "0x2c7"}
```

`decompile_function(0xA5C5F0)` çıktısından (tamamı measured):

```c
v3 = a2;
if ( a2 == nullptr )
  return 0;
v5 = a3;
v37 = 1;
if ( a3 > 0 )
{
  for ( i = a3; i != 0; --i )
  {
    v6 = *(_DWORD *)(dword_12BC9C4 + 32);
    v36 = v3[2];
    sub_476C40(a1: &v36);
    if ( v34 == *(_DWORD *)(v6 + 704) || v34 == -16 )
    {
      v37 = 0;
    }
    else
    {
      v7 = sub_441060();
      v8 = a1[3393];
      v36 = v7;
      if ( v7 == v8 || *(_QWORD *)v3 < *(_QWORD *)(v7 + 16) )
      // ...
      if ( *v9 == v8 )
      {
        v11 = *v3;
        v31 = v3[1];
        v30 = v11;
        qmemcpy(v32, v3, sizeof(v32));
        v12 = sub_443FA0(a1: v27, a2: v28);
        sub_441770(a1: a1 + 3392, a2: v12);
      }
      else
      {
        qmemcpy(v29, v3, sizeof(v29));
        v10 = (void *)sub_440F00(a1: a1 + 3392);
        qmemcpy(v10, v29, 217);
      }
    }
    v3 = (_DWORD *)((char *)v3 + 217);
  }
```

Derinleştirme notları (measured, disassembly karşılıkları aşağıda):
- Döngü sayacı `a3`, ikinci fazda `v5 = a3` ile yeniden kullanılır (decompile line 86: `v5 = a3`).
- İkinci faz girişi measured:

```c
if ( (a1[3397] - a1[3396]) / 23 != 0 || a1[3394] == 0 )
{
  if ( v5 > 0 )
  {
    for ( j = v5; j != 0; --j )
    {
      v14 = *v3;
      if ( (unsigned __int8)sub_A55880(a1: *v3, a2: v3[1]) == 0 )
        sub_A5A2F0(a1: v14, a2: v3[1]);
      v3 = (_DWORD *)((char *)v3 + 217);
    }
  }
}
else
{
  sub_A5C530();
}
```

```c
// üçüncü faz (aktif takım düğümü), measured iskelet:
v15 = (_DWORD *)a1[3441];
v16 = (_DWORD *)*v15;
if ( (_DWORD *)*v15 != v15 )
{
  // ... v16[4] != *(a1+265 bayt) düğümü aranır, RB-tree yürüyüşü ...
  // ... eşleşen düğümde:
  // v22 = v16[338];
  // ... *(_QWORD *)(v23 + 16) >= *v21 karşılaştırması ...
  // if ( v26 != v16[338] && *v21 != 0 )
  //   qmemcpy((void *)(v26 + 24), v21, 0xD9u);
  // v21 = (_QWORD *)((char *)v21 + 217);
}
return v37;
```

- `sub_A5C5F0` xref'leri (measured, `get_xrefs_to(0xA5C5F0)`): `0xA5FE92 (sub_A5FE50)`, `0xA76258 (sub_A76240)`, `0xA805B2 (sub_A80580)`, `0xA8543B (sub_A85310)`, `0xA899CE (sub_A89830)`, `0xC54CCA (sub_C54B10)`, `0xC862E9 (sub_C86230)`.
- Öncül dosyadaki `+0x0C..+0xEC stat/level/XP`, `+0xED..+0x144 saha 11 slot`, `+0x145.. yedek 12 slot` iddiaları: bu oturumda `sub_A5C5F0` disassembly/decompile çıktısında bu offsetlere doğrudan okuma alıntısı yoktur → **`unmeasured`** (E2 tablosuna bak).

### E1.2 `sub_476C40` @ `0x00476C40` (measured)

`get_function_by_address(0x476C40)`:

```json
{"address": "0x476c40", "name": "sub_476C40", "size": "0x6a"}
```

`decompile_function(0x476C40)` çıktısı (tamamı measured):

```c
int **__userpurge sub_476C40@<eax>(int **result@<eax>, int a2@<ecx>, _DWORD *a3)
{
  v4 = *(int **)(a2 + 4);
  v5 = (int *)v4[1];
  while ( *((_BYTE *)v5 + 333) == 0 )
  {
    if ( v5[3] >= *a3 )
    {
      v4 = v5;
      v5 = (int *)*v5;
    }
    else
    {
      v5 = (int *)v5[2];
    }
  }
  v6 = *(int **)(a2 + 4);
  if ( v4 == v6 || *a3 < v4[3] )
    *result = v6;
  else
    *result = v4;
  return result;
}
```

Ham baytlar (measured, `read_memory_bytes(0x476C40, 106)`):

```text
0x55 0x8b 0xec 0x51 0x53 0x8b 0x5d 0x08 0x56 0x8b 0xf1 0x8b 0x56 0x04 0x8b 0x4a 0x04
0x80 0xb9 0x4d 0x01 0x00 0x00 0x00 0x75 0x1e ... 0x39 0x79 0x0c 0x7d 0x05 0x8b 0x49 0x08 ...
```

- `0x80 0xB9 0x4D 0x01 ...` = `cmp byte ptr [ecx+0x14D], 0` karşılığıdır (`0x14D` = 333 decimal, decompile `+333` ile tutarlı) → measured.
- `0x39 0x79 0x0C` = `cmp [ecx+0x0C], edi` karşılığıdır (`v5[3]` = node+12, decompile `v5[3]` ile tutarlı) → measured.
- Node alan adları (left/right/parent/color/key): isimlendirme için alıntı yoktur → **`unmeasured`**.
- `sub_476C40` xref sayısı bu oturumda 100+ döndü (ör. `0xA5C63B (sub_A5C5F0)`, `0xA58894`, `0xA5ABB3`, `0xC54B10` bölgesi dışı çok sayıda çağrı) → fonksiyonun genel amaçlı katalog/map arama rutini olduğu bu oturumda isimlendirilemez → **unmeasured** (sadece çağrı adresleri measured).

### E1.3 `sub_A80580` @ `0x00A80580` (measured, E2 temeli)

`decompile_function(0xA80580)` çıktısından:

```c
v2 = a2;
v3 = a1;
if ( a1 != 0 )
{
  *(_DWORD *)(a2 + 8472) += *(unsigned __int8 *)(a1 + 10);
  sub_A5C5F0(a1: *(_DWORD **)(dword_12BC9C4 + 44), a2: (_DWORD *)(a1 + 11), a3: *(unsigned __int8 *)(a1 + 10));
  LOBYTE(a1) = *(_BYTE *)(v3 + 4);
  if ( (_BYTE)a1 == 1 )
  {
    LOBYTE(a1) = sub_A7E500(a1: v2);
    return a1;
  }
  if ( (_BYTE)a1 != 0 )
    return a1;
  // ...
  *(_DWORD *)(v2 + 8468) |= 1u;
}
return a1;
```

- `a2+8472` = session+`0x2118`: `*(u8*)(payload+10)` eklenir → measured.
- `v2+8468` = session+`0x2114`: `|= 1u` → measured.
- Bu iki sayının anlam adları (toplam kart sayacı / yüklendi bayrağı): isim için alıntı yoktur → **unmeasured** (sadece adres+işlem measured).

---

## E2 — 217 bayt (0xD9) stride alan haritası

Stride measured (üç ayrı adreste aynı sabit, `disassemble_function(0xA5C5F0)`):

```text
0xa5c709  add ebx, 0D9h
0xa5c776  add ebx, 0D9h
0xa5c89c  add ebx, 0D9h
```

```text
0xa5c6b8  mov ecx, 36h  (+ movsd / movsb zinciri, 54*4+1 = 217)
0xa5c892  mov ecx, 36h  (+ movsd / movsb zinciri, 54*4+1 = 217)
0xa5c899  movsd ,
0xa5c89b  movsb ,
0xa5c899 satırı decompile karşılığı: qmemcpy((void *)(v26 + 24), v21, 0xD9u);
```

| Kayıt offseti | Boyut | Doğrudan okuma (measured alıntı) | Durum |
|---|---|---|---|
| `+0x00` | u32 (4B) | `0xa5c680 mov edx, [ebx]` ; decompile `*v3`, `v11 = *v3`, `v14 = *v3`, `mov ecx,[ebx] / or ecx,[ebx+4]` (`0xA5C888-88A`) | **measured**: QWORD anahtarın alt yarısı olarak kullanılır |
| `+0x04` | u32 (4B) | `0xa5c676 mov ecx, [ebx+4]` ; decompile `v3[1]`, `v31 = v3[1]`; ikinci faz `0xa5c758 mov eax,[ebx+4]` → `sub_A55880(a1:*v3, a2:v3[1])` argümanı | **measured**: QWORD anahtarın üst yarısı olarak kullanılır |
| `+0x08` | u32 (4B) | `0xa5c628 mov ecx, [ebx+8]` ; decompile `v36 = v3[2]` → `sub_476C40(&v36)` arama anahtarı | **measured**: katalog arama anahtarı (`cdd` adı unmeasured, sadece `v3[2]` measured) |
| `+0x0C .. +0xD8` | 205B | Bu aralıkta tekil alan okuması yoktur; sadece toplu kopya: `mov ecx,36h + movsd/movsb` ve `qmemcpy(v29/v32, v3, 217)` | **unmeasured**: iç alan sınırları/stat/level/skill/formasyon iddiaları için alıntı yok |
| Zarftan gelen kayıt adedi | u8 | `sub_A80580`: `*(unsigned __int8 *)(a1 + 10)` (decompile line 13-14) | **measured** |
| Kayıt dizisi başlangıcı | — | `sub_A80580`: `(_DWORD *)(a1 + 11)` (decompile line 14) | **measured** |
| Zarftaki mod baytı | u8 | `sub_A80580`: `*(_BYTE *)(v3 + 4)`; `== 1 → sub_A7E500`, `!= 0 → return`, `== 0 → devam + *(v2+8468) \|= 1` | **measured** (sadece kontrol akışı; bayta isim vermek unmeasured) |
| `[payload+0x05..0x09]` 5 bayt | 5B | Okuma/yazma alıntısı yoktur | **unmeasured** |
| Öncül dosyanın `+0x0C..+0xEC stats`, `+0xED..+0x144 11×8 saha`, `+0x145.. 12×8 yedek` satırları | — | Bu oturum alıntılarında karşılık yoktur | **unmeasured** |

Tamamlayıcı measured notlar:
- `sub_A55880` decompile (measured): `v6 = (_DWORD *)(v4 - 88)`, `while (*v6 != a2 || v6[1] != a3) { ... v6 += 2; if (v5 >= 11) ... }`, sonra `v8 = (_DWORD *)v4`, `while (*v8 != a2 || v8[1] != a3) { ... v8 += 2; if (v7 >= 12) ... }`. Bu, 11 ve 12 elemanlı `(u32,u32)` çift-dizisi taramasıdır; ancak bu dizilerin 217 baytlık kart kaydının hangi offsetinde olduğu bu oturumda ölçülmedi → **unmeasured**.
- `sub_A5A2F0` decompile (measured): `(v7 - v9)/23` stride ile `(_QWORD *)((char *)v11 + 23)` yürüyüşü ve `*v11 == a3` karşılaştırması vardır (23 baytlık ayrı tablo). 217 baytlık kayıtla ilişkisi ölçülmedi → **unmeasured**.
- `sub_A5C530` decompile (measured): `if (sub_A55880(a1, a2: *(_DWORD *)(v3 + 24), a3: *(_DWORD *)(v3 + 28)) == 0)` — düğüm+içi `(cid,season)` okuması `+24/+28` üzerindendir (aşağıda E3). Kart tel kaydının `+0x0C..` içeriğine dair alıntı vermez → **unmeasured**.

---

## E3 — session+0x3500 RB-tree düğüm yapısı ve ekleme koşulu

### E3.1 Map tabanı (measured)

```text
0xa5c65e  lea eax, [edi+3500h]
0xa5c664  call sub_441060
0xa5c669  mov esi, [edi+3504h]
0xa5c66f  mov [ebp+var_C], eax
0xa5c672  cmp eax, esi
0xa5c674  jz loc_A5C68C
```

Decompile karşılığı (measured):

```c
v7 = sub_441060();
v8 = a1[3393];
v36 = v7;
if ( v7 == v8 || *(_QWORD *)v3 < *(_QWORD *)(v7 + 16) )
```

- `a1+3392` dword indeksi = `a1+0x3500` bayt (`3392*4 = 13568 = 0x3500`) → measured (disassembly `lea eax,[edi+3500h]`).
- `a1[3393]` = `a1+0x3504` (`mov esi,[edi+3504h]`) → measured (sadece adres+okuma; "end iterator" adı unmeasured).
- `dword`/`byte` ötesi map başlık düzeni ölçülmedi → **unmeasured**.

### E3.2 Düğüm anahtar karşılaştırması (measured)

```text
0xa5c676  mov ecx, [ebx+4]
0xa5c679  cmp ecx, [eax+14h]
0xa5c67c  jb loc_A5C68C
0xa5c67e  ja loc_A5C687
0xa5c680  mov edx, [ebx]
0xa5c682  cmp edx, [eax+10h]
0xa5c685  jb loc_A5C68C
0xa5c687  lea eax, [ebp+var_C]
0xa5c68c  mov [ebp+var_18], esi
```

- Düğüm anahtarı: `[node+0x10]` (alt u32) + `[node+0x14]` (üst u32), QWORD olarak `(*(_QWORD*)v3)` ile karşılaştırılır → measured.
- Sıralama yönü/işaretsizlik/etiket (lower_bound/upper_bound): ad için alıntı yoktur → **unmeasured** (sadece `jb/ja/jb` zinciri measured).

### E3.3 Ekleme dallanması (measured)

```text
0xa5c692  mov eax, [eax]
0xa5c694  cmp eax, esi
0xa5c698  jz loc_A5C6CA
0xa5c6a8  movsd ,            (bulk kopya yolu)
0xa5c6aa  add eax, 3500h
0xa5c6af  push eax
0xa5c6b3  call sub_440F00
0xa5c6c5  movsd ,
0xa5c6c7  movsb ,
0xa5c6ca  mov ecx, [ebx+4]   (loc_A5C6CA)
0xa5c6cd  mov eax, [ebx]
0xa5c6fa  call sub_443FA0
0xa5c704  call sub_441770
```

Decompile karşılığı (measured):

```c
if ( *v9 == v8 )
{
  v11 = *v3; v31 = v3[1]; v30 = v11;
  qmemcpy(v32, v3, sizeof(v32));   // 217 bayt (stack _BYTE[217], disassembly var_1EC/var_104)
  v12 = sub_443FA0(a1: v27, a2: v28);
  sub_441770(a1: a1 + 3392, a2: v12);
}
else
{
  qmemcpy(v29, v3, sizeof(v29));   // 217 bayt
  v10 = (void *)sub_440F00(a1: a1 + 3392);
  qmemcpy(v10, v29, 217);
}
```

- Ekleme koşulu cümlesi (measured, sadece adres+değer): `*v9 == v8` ise `sub_443FA0`+`sub_441770` yolu, değilse `sub_440F00`+217 bayt kopya yolu. `*v9`/`v8`1129'un "lower_bound/upper_bound/hint" adları → **unmeasured**.
- `sub_441060` / `sub_440F00` / `sub_443FA0` / `sub_441770` iç semantiği bu oturumda decompile edilmedi → **unmeasured**.

### E3.4 Üçüncü faz düğüm gömülü kaydı (measured)

```text
0xa5c781  mov edi, [esi+35C4h]
0xa5c787  mov edx, [edi]
0xa5c820  mov ecx, [edx+548h]
0xa5c826  mov eax, [ecx+4]
0xa5c829  cmp byte ptr [eax+0F9h], 0
0xa5c832  mov esi, [eax+14h]
0xa5c835  cmp esi, [ebx+4]
0xa5c83c  mov esi, [eax+10h]
0xa5c83f  cmp esi, [ebx]
0xa5c848  mov ecx, eax
0xa5c84a  mov eax, [eax]
0xa5c855  mov eax, [edx+548h]
0xa5c88f  lea edi, [eax+18h]
0xa5c892  mov ecx, 36h
0xa5c899  movsd ,
0xa5c89b  movsb ,
```

Decompile karşılıkları (measured):

```c
v15 = (_DWORD *)a1[3441];
v16 = (_DWORD *)*v15;
// ...
v22 = v16[338];
// ...
if ( *(_QWORD *)(v23 + 16) >= *v21 ) { v22 = v23; v23 = *(_DWORD *)v23; }
else { v23 = *(_DWORD *)(v23 + 8); }
// ...
if ( v26 != v16[338] && *v21 != 0 )
  qmemcpy((void *)(v26 + 24), v21, 0xD9u);
v21 = (_QWORD *)((char *)v21 + 217);
```

- `a1[3441]` dword = `a1+0x35C4` bayt (`3441*4 = 13764 = 0x35C4`, disassembly `mov edi,[esi+35C4h]`) → measured.
- `v16[338]` dword = düğüm+`0x548` bayt (`338*4 = 1352 = 0x548`, disassembly `mov ecx,[edx+548h]`) → measured.
- Düğüm anahtarı yine `+0x10`/`+0x14` (`[eax+10h]`/`[eax+14h]`, QWORD `*v21` ile) → measured.
- Hedef: düğüm+`0x18` (`lea edi,[eax+18h]`, decompile `(v26 + 24)`, `0xD9u` uzunluk) → measured.
- İkinci ağaçtaki `+0xF9` (249) bayt testi (`cmp byte ptr [eax+0F9h],0`) ile birinci ağaçtaki `+333`/`+0x14D` ve `0xA5C79C cmp byte ptr [edx+5ADh],0` (`0x5AD` = 1453) baytlarının renk/nil/sentinel anlamları → **unmeasured** (sadece offset+test measured).
- `sub_A5C530` tamamlayıcısı (measured): `v3 = **(_DWORD **)(a1 + 13572)` düğümünden `*(_DWORD *)(v3 + 24)` ve `*(_DWORD *)(v3 + 28)` okunur (`a1+13572` = `a1+0x3504` bölgesi; `+24/+28` = gömülü kaydın `+0x00/+0x04` karşılığı). Bu eşleşmenin ötesinde düğüm başlık şeması → **unmeasured**.

---

## E4 — Doorman `sub_476C40` içinde `v37=0` reddini tetikleyen tam koşul (measured)

`sub_A5C5F0` içindeki ret sitesi (measured, disassembly):

```text
0xa5c620  mov eax, dword_12BC9C4
0xa5c625  mov esi, [eax+20h]
0xa5c628  mov ecx, [ebx+8]
0xa5c62b  lea edx, [ebp+var_C]
0xa5c62e  mov [ebp+var_C], ecx
0xa5c631  push edx
0xa5c632  lea ecx, [esi+2BCh]
0xa5c638  lea eax, [ebp+var_14]
0xa5c63b  call sub_476C40
0xa5c640  mov eax, [ebp+var_14]
0xa5c643  cmp eax, [esi+2C0h]
0xa5c649  jz loc_A5C650
0xa5c64b  add eax, 10h
0xa5c64e  jnz loc_A5C659
0xa5c650  mov [ebp+var_5], 0
0xa5c654  jmp loc_A5C709
```

Decompile karşılığı (measured):

```c
v6 = *(_DWORD *)(dword_12BC9C4 + 32);
v36 = v3[2];
sub_476C40(a1: &v36);
if ( v34 == *(_DWORD *)(v6 + 704) || v34 == -16 )
{
  v37 = 0;
}
```

- `v6` = `[dword_12BC9C4+32]` (`mov esi,[eax+20h]`, `0x20` = 32) → measured.
- Map tabanı `v6+0x2BC` (`lea ecx,[esi+2BCh]`, `0x2BC` = 700) → measured (sadece adres; "katalog map" adı unmeasured).
- End karşılaştırması `[v6+0x2C0]` (`cmp eax,[esi+2C0h]`, `0x2C0` = 704) → measured.
- İkinci disjunct `add eax,10h / jnz` = `v34+0x10 == 0`, yani `v34 == 0xFFFFFFF0` (`-16`) → measured (decompile `v34 == -16` ile birebir).
- `sub_476C40` dönüş sözleşmesi (measured, E1.2 decompile lines 20-24):

```c
v6 = *(int **)(a2 + 4);
if ( v4 == v6 || *a3 < v4[3] )
  *result = v6;
else
  *result = v4;
```

- Dolayısıyla `v37=0` tam koşulu (measured): `(v34 == [gd+0x2C0]) OR (v34 == 0xFFFFFFF0)`. Burada `v34` = `sub_476C40` sonuç iteratorü, `gd` = `[dword_12BC9C4+0x20]`, arama girdisi = `v3[2]` = kayıt `+0x08`.
- Aşağıdakiler **unmeasured**: `[gd+0x2C0]` değerinin nasıl kurulduğu, `-16` (`0xFFFFFFF0`) sabitinin tahsisçi/sentinel anlamı, `.vlcache` dosya adıyla bu map'in bağı (öncül dosyadaki `PlayerCard_*.vlcache` cümlesi için bu oturumda alıntı yoktur), reddedilen kartta istemcinin çizeceği ekran davranışı (boş silüet/kilit cümlesi için alıntı yoktur).

---

## E5 — Kart görseli / animasyonunun çözüldüğü alan

**Sonuç: `unmeasured`.**

Negatif kanıt (measured):
- `sub_A5C5F0` disassembly'sinde `ebx` (kart kaydı) üzerinden doğrudan okunan tek offsetler `+0x00`, `+0x04`, `+0x08`'dir (`0xA5C628 [ebx+8]`, `0xA5C676 [ebx+4]`, `0xA5C680 [ebx]`, `0xA5C75B/0xA5C758 [ebx]/[ebx+4]`, `0xA5C888-88A [ebx]/[ebx+4]`). `+0x0C..+0xD8` aralığına tekil alan okuması yoktur; tamamı `ecx=0x36h + movsd/movsb` toplu kopyadır.
- `sub_A55880` ve `sub_A5A2F0` decompile'ları yalnızca `(cid,season)` QWORD anahtarını tüketir (`sub_A55880`: `*v6 != a2 || v6[1] != a3`, 11/12 döngüsü; `sub_A5A2F0`: `*v11 == a3`, 23 bayt stride tablo). Görsel/animasyon alanına okuma içermez.
- String tablosunda görsel çağrışımlı adlar vardır (measured, `list_strings_filter("PlayerCard")`): `/PlayerCardTex.VLWH` (`0xF8BE60`), `SetPlayerCardImg` (`0xF8E93C`), `SetPlayerCardInfo` (`0xF8EB1C`), `SetCardDetailPlayerCardImg` (`0xF8E11C`) vb. Ancak bu stringlerin 217 baytlık tel kaydının herhangi bir offsetine bağlayan xref/decompile alıntısı bu oturumda üretilmedi.
- Dolayısıyla "görsel X offsetinden çözülür" biçiminde measured bir cümle kurulamaz → tüm aday offsetler (`+0x08 cdd` dahil) görsel çözümleme bakımından **`unmeasured`**, sıfır bırakıldı.

---

## Bloklanan maddeler (bu oturumda ölçülemedi)

1. 217 bayt kaydın `+0x0C..+0xD8` iç şeması (stat/level/XP/skill/slot iddiaları) → `unmeasured`.
2. `session+0x3500` ve `+0x35C4` map/düğüm yapılarının alan adları ve tahsisçi semantiği (`std::map` dahil) → `unmeasured`.
3. `gd+0x2BC` map içeriğinin `.vlcache` dosyasından yüklendiği iddiası → `unmeasured`.
4. `v37=0` sonrası istemci ekran davranışı (silüet/kilit) → `unmeasured`.
5. E5 görsel/animasyon alanı → `unmeasured`.
6. `sub_476C40` düğüm `+333` / `+12`, ikinci ağaç `+0xF9` / `+0x5AD` baytlarının adlandırılması → `unmeasured`.
7. Tel zarfı `[0x05..0x09]` 5 bayt ve `flag`/`count` alan adları → adres+işlem measured, isimlendirme `unmeasured`.
