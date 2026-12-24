# Web test kontrol listesi

Her satır bir soru. Kapsam dışına çıkma, yalnız kendi test hesaplarını kullan.

## Başlamadan
- [ ] Program kurallarını baştan sona okudum
- [ ] kapsam.txt dolu, hariç tutulanlar da yazılı
- [ ] Otomatik tarama serbest mi, istek sınırı var mı?
- [ ] İki test hesabım var (A ve B)

## Giriş ve oturum
- [ ] Çıkış yapınca eski oturum gerçekten ölüyor mu?
- [ ] Parola değişince diğer oturumlar kapanıyor mu?
- [ ] Parola sıfırlama bağlantısı tek kullanımlık mı, süresi var mı?
- [ ] Giriş ve sıfırlama hataları hesabın var olduğunu belli ediyor mu?
- [ ] Çerezlerde Secure, HttpOnly ve SameSite var mı?

## Yetki
- [ ] A hesabı, B'nin kayıt numarasıyla B'nin verisini görebiliyor mu?
- [ ] Aynı deneme yazma ve silme isteklerinde ne yapıyor?
- [ ] Normal kullanıcı yönetici adresini doğrudan çağırabiliyor mu?
- [ ] Arayüzde gizli alanlar istekte değiştirilebiliyor mu?

## Girdi
- [ ] Yazdığım metin sayfada kaçışsız mı gösteriliyor?
- [ ] Aynı veri başka yerde (e-posta, PDF, yönetici ekranı) nasıl çıkıyor?
- [ ] Arama ve sıralama parametreleri veritabanı hatası üretiyor mu?
- [ ] Sunucu, verdiğim adrese kendisi istek atıyor mu?
- [ ] Dosya yüklemede tür ve boyut sunucuda da denetleniyor mu?

## İş mantığı
- [ ] Adımlar atlanabiliyor mu?
- [ ] Negatif, sıfır ya da çok büyük miktar kabul ediliyor mu?
- [ ] Tek kullanımlık kod aynı anda iki istekte kullanılabiliyor mu?

## Yapılandırma
- [ ] Hata sayfaları yol, sürüm ya da sorgu sızdırıyor mu?
- [ ] CORS, istek yapan kaynağı olduğu gibi geri mi yansıtıyor?
- [ ] Boşta kalmış alt alan adı var mı?

## Göndermeden
- [ ] Açığı sıfırdan bir kez daha tekrarladım
- [ ] Etki kısmında yalnız gösterebildiğim şey yazıyor
- [ ] Kanıtlar maskelendi
- [ ] Oluşturduğum test verisini temizledim
