# Exosy BugBounty

Bug bounty çalışırken tekrar eden işleri kısaltan küçük bir Python aracı, bir rapor şablonu ve Türkçe kontrol listesi.

Hedefe istek göndermez, internete hiç bağlanmaz. Python 3.9 ve üstü yeterli, ek paket yok.

## Kurulum

```bash
git clone https://github.com/Exosy/Exosy-BugBounty.git
cd Exosy-BugBounty
```

`kapsam.ornek.txt` dosyasını `kapsam.txt` adıyla kopyala ve programın kapsamını yaz:

```text
example.com
*.example.com
!admin.example.com
192.0.2.0/24
```

`!` ile başlayan satır hariç demektir ve her zaman önceliklidir. Listede olmayan her şey kapsam dışı sayılır.

## Komutlar

**Adres kapsamda mı?**

```bash
python bugbounty.py kapsam api.example.com admin.example.com
# KAPSAMDA  api.example.com
# DISARIDA  admin.example.com
```

Başka bir aracın çıktısını süzmek için:

```bash
cat adresler.txt | python bugbounty.py kapsam --sade > temiz.txt
```

`https://example.com@kotu.net` gibi yanıltıcı adreslerde gerçek alan adına bakar.

**CVSS 3.1 puanı**

```bash
python bugbounty.py cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
# 6.1 Orta
```

**Yeni bulgu**

```bash
python bugbounty.py yeni "Profil sayfasında IDOR" --hedef app.example.com --cvss AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
```

`bulgular/` altında tarihli bir klasör, içinde `rapor.md` ve `kanit/` açar.

**Kanıtı maskele**

```bash
python bugbounty.py maskele istek.txt > istek-temiz.txt
```

Token, çerez değeri, parola alanı, JWT, AWS ve GitHub anahtarı, e-posta, kart numarası ve T.C. kimlik numarasını gizler. Tanımadığı bir biçim kalabilir, göndermeden önce sen de bak.

## Belgeler

- [Web test kontrol listesi](belgeler/kontrol-listesi.md)
- [Sorumlu bildirim](belgeler/sorumlu-bildirim.md)

## Not

`bulgular/` ve `kapsam.txt` `.gitignore` içinde, yanlışlıkla depoya gitmez.
Yalnız izin verilen sistemlerde kullan.

Testler: `python -m unittest discover -s test`

Lisans: MIT
