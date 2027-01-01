package tr.kimlik.core;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/** Çipten toplanan ham verilerden nihai kararı üretir. Telefona/NFC'ye bağımlılığı yoktur. */
public final class Verifier {

    public enum ChipAuth { NOT_RUN, PASSED, FAILED }

    public static final class Evidence {
        public String documentNumber, birthDate, expiryDate; // kullanıcı girdisi (tarihler YYAAGG)
        public byte[] sod, cardAccess;
        public final Map<Integer, byte[]> dataGroups = new TreeMap<>();
        /** PASSED yalnızca yeni oturum anahtarlarıyla bir dosya okunabildiyse verilmelidir. */
        public ChipAuth chipAuth = ChipAuth.NOT_RUN;
        public byte[] aaChallenge, aaResponse;
        public boolean aaRefused; // DG15 var ama çip imza üretmeyi reddetti
    }

    public static final class Result {
        public final List<Check> checks = new ArrayList<>();
        public Verdict verdict;
        public Mrz mrz; // yalnızca imza ve bütünlük doğrulandıysa dolu
        public boolean photoTrusted;
        public String signerDetails; // imzacı sertifikası dökümü (kişisel veri içermez)
    }

    public static Result verify(Evidence ev, TrustStore store, Date now) {
        Result r = new Result();
        try {
            run(ev, store, now, r);
        } catch (Exception e) {
            r.checks.add(new Check("ayristirma", Check.Status.FAIL, "Veri yapısı",
                    "Çipteki veri standarda uymuyor: " + e.getMessage()));
        }
        r.verdict = Verdict.of(r.checks);
        if (r.verdict == Verdict.SAHTE) { r.photoTrusted = false; r.mrz = null; }
        return r;
    }

    private static void run(Evidence ev, TrustStore store, Date now, Result r) throws Exception {
        PassiveAuth.Sod sod;
        try {
            sod = PassiveAuth.verifySignature(ev.sod);
        } catch (Exception e) {
            r.checks.add(new Check("sod", Check.Status.FAIL, "Dijital imza",
                    "Çipteki imza geçersiz: " + e.getMessage()));
            return;
        }
        r.checks.add(new Check("sod", Check.Status.OK, "Dijital imza", "Veri özetleri geçerli biçimde imzalanmış."));

        Check integrity = PassiveAuth.checkIntegrity(sod, ev.dataGroups);
        r.checks.add(integrity);
        if (integrity.status == Check.Status.FAIL) return;

        byte[] dg1 = ev.dataGroups.get(1);
        if (dg1 == null) {
            r.checks.add(new Check("mrz", Check.Status.UNKNOWN, "Kimlik bilgileri", "DG1 okunamadı."));
            return;
        }
        Mrz mrz = Mrz.fromDg1(dg1);
        r.signerDetails = PassiveAuth.describeSigner(sod, store);
        r.checks.addAll(PassiveAuth.checkTrust(sod, store, mrz.issuingState, now));

        byte[] dg14 = ev.dataGroups.get(14), dg15 = ev.dataGroups.get(15);
        Check downgrade = SecurityInfos.checkDowngrade(ev.cardAccess, dg14);
        if (downgrade != null) r.checks.add(downgrade);
        r.checks.add(clone(ev, sod, dg14, dg15));

        boolean same = mrz.documentNumber.equals(ev.documentNumber)
                && mrz.birthDate.equals(ev.birthDate) && mrz.expiryDate.equals(ev.expiryDate);
        if (!mrz.checkDigitsValid) r.checks.add(new Check("mrz", Check.Status.FAIL, "Kimlik bilgileri",
                "Çipteki MRZ kontrol rakamları hatalı."));
        else if (!same) r.checks.add(new Check("mrz", Check.Status.FAIL, "Kimlik bilgileri",
                "Çipteki seri no/tarihler, girdiğiniz (kartta basılı) bilgilerle uyuşmuyor."));
        else r.checks.add(new Check("mrz", Check.Status.OK, "Kimlik bilgileri",
                    "Çipteki bilgiler girdiğiniz bilgilerle aynı."));

        SimpleDateFormat f = new SimpleDateFormat("yyyyMMdd", Locale.ROOT);
        String expiry = "20" + mrz.expiryDate; // çipli belgelerin tümü 2000 sonrasıdır
        if (!expiry.matches("\\d{8}")) r.checks.add(new Check("tarih", Check.Status.UNKNOWN, "Geçerlilik süresi",
                "Son geçerlilik tarihi okunamadı."));
        else if (expiry.compareTo(f.format(now)) < 0) r.checks.add(new Check("tarih", Check.Status.FAIL,
                "Geçerlilik süresi", "Belgenin süresi DOLMUŞ. (Sahte olmayabilir ama geçersizdir.)"));
        else r.checks.add(new Check("tarih", Check.Status.OK, "Geçerlilik süresi", "Belgenin süresi devam ediyor."));

        r.mrz = mrz;
        r.photoTrusted = ev.dataGroups.containsKey(2) && integrity.status == Check.Status.OK;
    }

    private static Check clone(Evidence ev, PassiveAuth.Sod sod, byte[] dg14, byte[] dg15) {
        String t = "Kopya (klon) çip kontrolü";
        // İmzada var denilen anahtar saklanırsa kontrol atlanmış olur.
        if ((sod.lists(14) && dg14 == null) || (sod.lists(15) && dg15 == null))
            return new Check("klon", Check.Status.FAIL, t,
                    "Çip, imzada bulunan güvenlik anahtarı dosyasını vermedi.");
        boolean ca = SecurityInfos.supportsChipAuth(dg14);
        boolean aa = dg15 != null;
        if (ev.chipAuth == ChipAuth.FAILED)
            return new Check("klon", Check.Status.FAIL, t, "Çip gizli anahtarını kanıtlayamadı (Chip Authentication).");
        if (aa && (ev.aaRefused || ev.aaResponse != null)
                && !ActiveAuth.verify(dg15, dg14, ev.aaChallenge, ev.aaResponse))
            return new Check("klon", Check.Status.FAIL, t, "Çip rastgele sorumuzu doğru imzalayamadı (Active Authentication).");
        if ((ca && ev.chipAuth != ChipAuth.PASSED) || (aa && ev.aaResponse == null))
            return new Check("klon", Check.Status.UNKNOWN, t, "Desteklenen kopya kontrolü tamamlanamadı.");
        if (!ca && !aa)
            return new Check("klon", Check.Status.WARN, t,
                    "Bu belge kopya kontrolünü desteklemiyor. Gerçek bir çipin birebir kopyası ayırt edilemez.");
        return new Check("klon", Check.Status.OK, t, "Çip, kopyalanamayan gizli anahtara sahip olduğunu kanıtladı.");
    }
}
