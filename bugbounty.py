#!/usr/bin/env python3
"""Bug bounty çalışırken işe yarayan dört küçük komut. İnternete bağlanmaz.

  kapsam   adres programın kapsamında mı?
  cvss     CVSS 3.1 puanı
  yeni     bulgu klasörü ve rapor taslağı
  maskele  kanıttaki token, çerez, e-posta gibi verileri gizler
"""
import argparse
import datetime
import ipaddress
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

KOK = Path(__file__).resolve().parent


# kapsam

def host_bul(adres):
    """URL ya da alan adından sade host çıkarır, çıkaramazsa None."""
    # Tarayıcılar ters bölüyü bölü sayar; https://kotu.com\@example.com kotu.com'a gider.
    s = adres.strip().replace("\\", "/")
    if not s:
        return None
    try:
        host = urlsplit(s if "://" in s else "//" + s).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return host if re.fullmatch(r"[a-z0-9_.-]+", host) else None


def kapsam_oku(metin):
    """Satırları (dahil, haric) listelerine ayırır."""
    dahil, haric = [], []
    for no, satir in enumerate(metin.splitlines(), 1):
        s = satir.split("#")[0].strip()
        if not s:
            continue
        liste = haric if s.startswith("!") else dahil
        s = s.lstrip("!").strip()
        try:
            liste.append(("ag", ipaddress.ip_network(s, strict=False)))
            continue
        except ValueError:
            pass
        joker = s.startswith("*.")
        host = host_bul(s[2:] if joker else s)
        if host is None or "*" in s[2 if joker else 0:]:
            raise ValueError(f"kapsam satırı {no} anlaşılmadı: {satir.strip()}")
        if "/" in s.split("://")[-1].rstrip("/"):
            raise ValueError(f"kapsam satırı {no}: yol yazılamaz, yalnız alan adı ya da IP: {satir.strip()}")
        liste.append(("alt" if joker else "tam", host))
    return dahil, haric


def uyar(host, kural):
    tur, deger = kural
    if tur == "ag":
        try:
            return ipaddress.ip_address(host) in deger
        except ValueError:
            return False
    return host.endswith("." + deger) if tur == "alt" else host == deger


def kapsamda(adres, kurallar):
    dahil, haric = kurallar
    host = host_bul(adres)
    if host is None or any(uyar(host, k) for k in haric):
        return False
    return any(uyar(host, k) for k in dahil)


# cvss 3.1 (formül: first.org/cvss/v3-1/specification-document)

AGIRLIK = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0, "C": 1},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}
PR_KAPSAM_DEGISIR = {"N": 0.85, "L": 0.68, "H": 0.5}


def yukari_yuvarla(x):
    n = round(x * 100000)
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


def cvss(vektor):
    """Temel puanı ve seviyeyi döndürür."""
    parca = vektor.strip().upper().split("/")
    if parca[0].startswith("CVSS:"):
        if parca[0] != "CVSS:3.1":
            raise ValueError("yalnız CVSS 3.1 destekleniyor")
        parca = parca[1:]
    m = {}
    for p in parca:
        ad, _, deger = p.partition(":")
        if ad not in AGIRLIK or deger not in AGIRLIK[ad] or ad in m:
            raise ValueError(f"geçersiz ya da tekrarlanan bölüm: {p or '(boş)'}")
        m[ad] = deger
    eksik = [a for a in AGIRLIK if a not in m]
    if eksik:
        raise ValueError("eksik bölüm: " + ", ".join(eksik))
    a = {ad: AGIRLIK[ad][d] for ad, d in m.items()}
    degisir = m["S"] == "C"
    if degisir:
        a["PR"] = PR_KAPSAM_DEGISIR[m["PR"]]
    iss = 1 - (1 - a["C"]) * (1 - a["I"]) * (1 - a["A"])
    etki = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if degisir else 6.42 * iss
    somuru = 8.22 * a["AV"] * a["AC"] * a["PR"] * a["UI"]
    puan = 0.0 if etki <= 0 else yukari_yuvarla(min((1.08 if degisir else 1) * (etki + somuru), 10))
    for sinir, ad in ((9, "Kritik"), (7, "Yüksek"), (4, "Orta"), (0.1, "Düşük")):
        if puan >= sinir:
            return puan, ad
    return puan, "Yok"


# maskele

def tckn_mi(s):
    if len(s) != 11 or s[0] == "0":
        return False
    r = [int(c) for c in s]
    return (sum(r[0:9:2]) * 7 - sum(r[1:8:2])) % 10 == r[9] and sum(r[:10]) % 10 == r[10]


def kart_mi(s):
    r = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return 13 <= len(r) <= 19 and sum(sum(divmod(d * 2, 10)) if i % 2 else d for i, d in enumerate(r)) % 10 == 0


GIZLI_AD = r"(?:access_?token|refresh_?token|id_?token|csrf_?token|token|api_?key|client_?secret|secret|password|passwd|pwd|sifre|parola|session_?id|sid)"
KURALLAR = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[GIZLI anahtar]"),
    (re.compile(r"(?im)^((?:proxy-)?authorization:[ \t]*(?:bearer|basic|digest|token)?[ \t]*)\S.*$"), r"\1[GIZLI]"),
    (re.compile(r"(?im)^(x-(?:api-key|auth-token|csrf-token):[ \t]*)\S.*$"), r"\1[GIZLI]"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"), "[GIZLI jwt]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[GIZLI aws]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,})"), "[GIZLI github]"),
    (re.compile(rf'(?i)("{GIZLI_AD}"\s*:\s*)(?:"(?:[^"\\]|\\.)*"|[^\s,}}]+)'), r'\1"[GIZLI]"'),
    (re.compile(rf"(?i)(\b{GIZLI_AD}=)[^&\s;\"'<>]+"), r"\1[GIZLI]"),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "[GIZLI e-posta]"),
]


def maskele(metin):
    def cerez(m):
        # Çerez adı raporda işe yarar, değeri yaramaz.
        return m.group(1) + re.sub(r"=[^;\r\n]*", "=[GIZLI]", m.group(2))

    def set_cerez(m):
        return m.group(1) + "=[GIZLI]" + m.group(2)

    metin = re.sub(r"(?im)^(cookie:[ \t]*)(.*)$", cerez, metin)
    metin = re.sub(r"(?im)^(set-cookie:[ \t]*[^=\r\n]+)=[^;\r\n]*(.*)$", set_cerez, metin)
    for desen, yerine in KURALLAR:
        metin = desen.sub(yerine, metin)
    metin = re.sub(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)", lambda m: "[GIZLI kart]" if kart_mi(m.group()) else m.group(), metin)
    return re.sub(r"(?<!\d)\d{11}(?!\d)", lambda m: "[GIZLI tckn]" if tckn_mi(m.group()) else m.group(), metin)


# yeni

def kisa_ad(baslik):
    s = baslik.replace("İ", "i").replace("I", "ı").lower().translate(str.maketrans("çğıöşü", "cgiosu"))
    return re.sub(r"[^a-z0-9]+", "-", s).strip("-")[:60].strip("-") or "bulgu"


def yeni(baslik, hedef, vektor, kok, bugun=None):
    bugun = bugun or datetime.date.today().isoformat()
    onem = "belirlenmedi"
    if vektor:
        puan, ad = cvss(vektor)
        onem = f"{ad} ({puan:.1f}) `{vektor.strip().upper()}`"
    klasor = Path(kok) / f"{bugun}-{kisa_ad(baslik)}"
    if klasor.exists():
        raise ValueError(f"zaten var: {klasor}")
    metin = (KOK / "sablonlar" / "rapor.md").read_text(encoding="utf-8")
    for anahtar, deger in {"BASLIK": baslik, "HEDEF": hedef or "yazılacak", "TARIH": bugun, "ONEM": onem}.items():
        metin = metin.replace("{{" + anahtar + "}}", deger)
    (klasor / "kanit").mkdir(parents=True)
    (klasor / "rapor.md").write_text(metin, encoding="utf-8")
    return klasor


def main(argv=None):
    for akis in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Bug bounty yardımcı komutları")
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("kapsam", help="adresler kapsamda mı")
    p.add_argument("adres", nargs="*", help="boşsa her satırda bir adres olacak şekilde girişten okunur")
    p.add_argument("-k", "--kapsam", default="kapsam.txt", help="kapsam dosyası (varsayılan: kapsam.txt)")
    p.add_argument("-s", "--sade", action="store_true", help="yalnız kapsamdaki adresleri yaz")
    p = alt.add_parser("cvss", help="CVSS 3.1 puanı")
    p.add_argument("vektor")
    p = alt.add_parser("yeni", help="bulgu klasörü aç")
    p.add_argument("baslik")
    p.add_argument("--hedef")
    p.add_argument("--cvss")
    p.add_argument("--klasor", default="bulgular")
    p = alt.add_parser("maskele", help="gizli verileri maskele")
    p.add_argument("dosya", nargs="?", help="boşsa girişten okunur")
    a = ap.parse_args(argv)
    try:
        if a.komut == "cvss":
            puan, ad = cvss(a.vektor)
            print(f"{puan:.1f} {ad}")
        elif a.komut == "yeni":
            print(yeni(a.baslik, a.hedef, a.cvss, a.klasor) / "rapor.md")
        elif a.komut == "maskele":
            metin = Path(a.dosya).read_text(encoding="utf-8", errors="replace") if a.dosya else sys.stdin.read()
            sys.stdout.write(maskele(metin))
        else:
            kurallar = kapsam_oku(Path(a.kapsam).read_text(encoding="utf-8-sig"))
            adresler = a.adres or [s.strip() for s in sys.stdin if s.strip()]
            disarida = 0
            for adres in adresler:
                ok = kapsamda(adres, kurallar)
                disarida += not ok
                if ok and a.sade:
                    print(adres)
                elif not a.sade:
                    print(("KAPSAMDA  " if ok else "DISARIDA  ") + adres)
            return 1 if disarida else 0
    except (ValueError, OSError) as e:
        print(f"Hata: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
