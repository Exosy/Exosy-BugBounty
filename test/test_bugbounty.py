import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bugbounty as bb

KURAL = bb.kapsam_oku("""
example.com
*.example.com
!admin.example.com
!*.ic.example.com
192.0.2.0/24
!192.0.2.10
çay.example
""")


class Kapsam(unittest.TestCase):
    def test_icerde(self):
        for a in ("example.com", "https://EXAMPLE.com/yol?x=1", "api.example.com:8443", "a.b.example.com.",
                  "192.0.2.5", "http://192.0.2.5:8080/", "https://çay.example/", "xn--ay-3ia.example"):
            self.assertTrue(bb.kapsamda(a, KURAL), a)

    def test_disarda(self):
        for a in ("admin.example.com", "x.ic.example.com", "example.com.kotu.net", "kotuexample.com", "192.0.2.10",
                  "192.0.3.1", "https://example.com@kotu.net/", "https://kotu.net\\@example.com/",
                  "https://kotu.net/?u=example.com", "https://kotu.net#example.com", "", "http://[bozuk"):
            self.assertFalse(bb.kapsamda(a, KURAL), a)

    def test_yildiz_ana_alan_adini_kapsamaz(self):
        self.assertFalse(bb.kapsamda("example.com", bb.kapsam_oku("*.example.com")))

    def test_bos_kapsam_her_seyi_disarda_sayar(self):
        self.assertFalse(bb.kapsamda("example.com", bb.kapsam_oku("# bos\n")))

    def test_anlasilmayan_satir_sessizce_gecilmez(self):
        for s in ("api.*.example.com", "example.com/api", "*"):
            with self.assertRaises(ValueError, msg=s):
                bb.kapsam_oku(s)

    def test_ornek_dosya_okunur(self):
        bb.kapsam_oku((bb.KOK / "kapsam.ornek.txt").read_text(encoding="utf-8"))


class Cvss(unittest.TestCase):
    def test_bilinen_puanlar(self):
        for v, puan, ad in (
            ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Kritik"),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Kritik"),
            ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "Yüksek"),
            ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "Yüksek"),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "Yüksek"),
            ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Orta"),
            ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "Orta"),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "Yok"),
        ):
            self.assertEqual(bb.cvss("CVSS:3.1/" + v), (puan, ad), v)

    def test_hatali_vektor(self):
        for v in ("", "AV:N", "CVSS:4.0/AV:N", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                  "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
            with self.assertRaises(ValueError, msg=v):
                bb.cvss(v)


class Maskele(unittest.TestCase):
    def test_gizliler_gider(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
        metin = "\n".join([
            "GET /a?token=abc123&sayfa=2 HTTP/1.1", "Authorization: Bearer gizlideger", "Cookie: oturum=qwerty; tema=koyu",
            "Set-Cookie: oturum=yenideger; HttpOnly; Path=/", "X-Api-Key: anahtar99", f"jwt {jwt}",
            '{"password": "p\\"arola1", "id": 7, "api_key":12345}', "kisi@example.com", "4111 1111 1111 1111", "10000000146"])
        c = bb.maskele(metin)
        for gizli in ("abc123", "gizlideger", "qwerty", "koyu", "yenideger", "anahtar99", jwt, "arola1", "12345",
                      "kisi@", "4111", "10000000146"):
            self.assertNotIn(gizli, c)
        for kalan in ("sayfa=2", "oturum=", "tema=", "HttpOnly; Path=/", '"id": 7', "Authorization: Bearer"):
            self.assertIn(kalan, c)

    def test_siradan_sayi_ve_metin_kalir(self):
        for s in ("siparis 12345678901", "4111 1111 1111 1112", "1.2.3.4 200 OK", "tokenizer hizli", "Türkçe ğüşiöç"):
            self.assertEqual(bb.maskele(s), s)


class Yeni(unittest.TestCase):
    def test_klasor_ve_rapor(self):
        with tempfile.TemporaryDirectory() as g:
            k = bb.yeni("Profil Sayfasında IDOR: İsim Görünüyor", "app.example.com",
                        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", g, "2026-01-02")
            self.assertEqual(k.name, "2026-01-02-profil-sayfasinda-idor-isim-gorunuyor")
            r = (k / "rapor.md").read_text(encoding="utf-8")
            self.assertIn("Orta (4.3)", r)
            self.assertNotIn("{{", r)
            self.assertTrue((k / "kanit").is_dir())
            with self.assertRaises(ValueError):
                bb.yeni("Profil Sayfasında IDOR: İsim Görünüyor", None, None, g, "2026-01-02")

    def test_baslik_klasor_disina_cikamaz(self):
        with tempfile.TemporaryDirectory() as g:
            self.assertEqual(bb.yeni("../../kacak", None, None, g).parent, Path(g))


if __name__ == "__main__":
    unittest.main()
