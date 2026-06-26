# Basic Port Scanner — Mini Nmap

Saf Python (yalnızca standart kütüphane) ile yazılmış, **TCP connect** taraması ve
**banner grabbing** yapan komut satırı port tarayıcısı. Eşzamanlı (çok iş parçacıklı),
CIDR destekli, renkli ve interaktif.

> ⚠️ **Etik & yasal uyarı:** Bu araç **yalnızca sahibi olduğun ya da test izni verilen
> sistemlerde** kullanılmalıdır. İzinsiz port taraması birçok ülkede yasalara aykırıdır.
> Sorumlu kullanım tamamen kullanıcının yükümlülüğündedir.

---

## Özellikler

- **TCP connect taraması** — soket bağlantısıyla açık portları tespit eder
- **Banner grabbing** — açık portlardan servis bilgisini okur; HTTP portlarında `HEAD` isteği gönderir
- **Eşzamanlılık** — `ThreadPoolExecutor` ile paralel tarama (ayarlanabilir iş parçacığı sayısı)
- **Esnek hedef** — tek IP veya CIDR bloğu (`192.168.1.0/24`)
- **Esnek port** — tekil, liste ve aralık (`22,80,8000-8100`)
- **Servis çözümleme** — port numarasından bilinen servis adı
- **Girdi doğrulama** — geçersiz port/aralık/hedef için net hatalar
- **Sıfır bağımlılık** — sadece Python standart kütüphanesi (`socket`, `ipaddress`, `concurrent.futures`)

## Gereksinim

- Python 3.8+
- Harici paket **yok**

## Kullanım

```bash
python3 port_scanner.py
```

İnteraktif menü açılır:

```
── Ana Menü ─────────────────────────────────────
  [1] Yeni Tarama
  [2] Hakkında
  [3] Çıkış
```

`[1]` ile hedef, port aralığı ve iş parçacığı sayısını girersin.

### Desteklenen formatlar

| Alan | Örnekler |
|---|---|
| Hedef | `192.168.1.10` · `192.168.1.0/24` |
| Portlar | `80` · `1-1024` · `22,80,8000-8100` |

### Örnek çıktı

```
[ 192.168.1.10 ]
  PORT    SERVİS      BANNER
  ------------------------------------------------
  22      ssh         SSH-2.0-OpenSSH_9.6
  80      http        HTTP/1.0 200 OK
  443     https       (HTTPS — raw banner alınamaz)
```

## Nasıl çalışır (kısa)

1. Hedef CIDR/IP → `ipaddress` ile host listesine açılır
2. Her host için portlar bir iş parçacığı havuzunda paralel denenir (`tcp_connect`)
3. Açık portlarda banner okunur (`grab_banner`) — HTTP'de `HEAD`, diğerlerinde gelen veri
4. Sonuçlar port → servis → banner olarak renkli yazdırılır

## Lisans

MIT — bkz. [LICENSE](LICENSE).

---

*Eğitim ve yetkili güvenlik testi amaçlı yazılmıştır. Bilgili ve sorumlu kullanın.*
