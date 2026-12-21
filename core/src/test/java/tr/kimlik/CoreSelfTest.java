package tr.kimlik;

import tr.kimlik.mrz.BacKeys;
import tr.kimlik.mrz.CheckDigit;
import tr.kimlik.mrz.MrzData;
import tr.kimlik.mrz.MrzFinder;
import tr.kimlik.mrz.MrzParser;
import tr.kimlik.verify.MrzNfcVerifier;
import tr.kimlik.verify.TcKimlikNo;

import java.nio.charset.StandardCharsets;

/** Android bağımlılığı olmayan çekirdek mantık için bağımsız test (JUnit gerektirmez). */
public final class CoreSelfTest {

    private static int passed = 0, failed = 0;

    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("  PASS  " + name); }
        else      { failed++; System.out.println("  FAIL  " + name); }
    }

    // ICAO 9303 TD1 specimen MRZ
    static final String L1 = "I<UTOD231458907<<<<<<<<<<<<<<<";
    static final String L2 = "7408122F1204159UTO<<<<<<<<<<<6";
    static final String L3 = "ERIKSSON<<ANNA<MARIA<<<<<<<<<<";

    public static void main(String[] args) throws Exception {
        System.out.println("Check digit");
        check("L898902C3 -> 6", CheckDigit.compute("L898902C3") == '6');
        check("740812 -> 2", CheckDigit.compute("740812") == '2');
        check("950712 -> 2", CheckDigit.compute("950712") == '2');

        System.out.println("BAC anahtar türetme (bağımsız Python/hashlib referans hesabına karşı)");
        BacKeys k = BacKeys.fromMrzInfo("L898902C3674081229507122");
        check("K.seed", k.kSeedHex().equals("3240265FB3C796128C32796ADB9577C2"));
        check("K.ENC",  k.kEncHex().equals("E6EFE62A521A7573344F02047586542F"));
        check("K.MAC",  k.kMacHex().equals("EA9B46C13B49735473D09489920879C7"));

        System.out.println("MRZ ayrıştırma (TD1 specimen)");
        MrzData m = MrzParser.parse(L1, L2, L3);
        check("belge no D23145890", m.documentNumber.equals("D23145890"));
        check("doğum 740812", m.birthDate.equals("740812"));
        check("cinsiyet F", m.sex.equals("F"));
        check("soyad ERIKSSON", m.primaryName.equals("ERIKSSON"));
        check("ad ANNA MARIA", m.secondaryName.equals("ANNA MARIA"));
        check("OCR boşluk normalizasyonu", MrzParser.parse(L1.replace('<', ' '), L2, L3).documentNumber.equals("D23145890"));

        boolean rejected = false;
        try { MrzParser.parse(L1, "7408122F1204158UTO<<<<<<<<<<<6", L3); } catch (MrzParser.ParseException e) { rejected = true; }
        check("bozuk check digit reddedilir", rejected);

        System.out.println("TC kimlik no algoritması");
        check("10000000146 geçerli", TcKimlikNo.isValid("10000000146"));
        check("10000000147 geçersiz", !TcKimlikNo.isValid("10000000147"));
        check("0 ile başlayan geçersiz", !TcKimlikNo.isValid("01000000146"));
        check("10 hane geçersiz", !TcKimlikNo.isValid("1000000014"));

        System.out.println("MRZ <-> DG1 çapraz doğrulama");
        byte[] dg1 = buildDg1(L1 + L2 + L3);
        MrzNfcVerifier.Result ok = MrzNfcVerifier.verify(new String[]{L1, L2, L3}, dg1, null);
        check("aynı MRZ eşleşir", ok.ok);

        // Kameradan okunan MRZ, çipten farklı bir kişiye ait (ad değişmiş, check digit'ler geçerli kalsın diye satır 3 değiştirildi)
        String l3Other = L3.replace("ANNA", "ANNE");
        MrzNfcVerifier.Result bad = MrzNfcVerifier.verify(new String[]{L1, L2, l3Other}, dg1, null);
        check("farklı ad -> eşleşmez", !bad.ok && bad.mismatches.stream().anyMatch(s -> s.startsWith("Ad")));

        // Farklı belge (check digit'ler geçerli olacak şekilde değil; parse hatası da reddetme sayılır)
        MrzNfcVerifier.Result bad2 = MrzNfcVerifier.verify(new String[]{L1, L2.replace("7408122", "7408123"), L3}, dg1, null);
        check("farklı MRZ satırı -> reddedilir", !bad2.ok);

        MrzNfcVerifier.Result garbage = MrzNfcVerifier.verify(new String[]{L1, L2, L3}, new byte[]{1, 2, 3}, null);
        check("bozuk DG1 -> reddedilir", !garbage.ok);

        System.out.println("Pasaport (TD3 specimen)");
        String p1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
        String p2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
        MrzData p = MrzParser.parseTd3(p1, p2);
        check("TD3 belge no", p.documentNumber.equals("L898902C3"));
        check("TD3 doğum/geçerlilik", p.birthDate.equals("740812") && p.expiryDate.equals("120415"));
        check("TD3 ad soyad", p.primaryName.equals("ERIKSSON") && p.secondaryName.equals("ANNA MARIA"));
        boolean td3Rejected = false;
        try { MrzParser.parseTd3(p1, p2.replace("7408122", "7408123")); } catch (MrzParser.ParseException e) { td3Rejected = true; }
        check("TD3 bozuk check digit reddedilir", td3Rejected);
        check("TD3 kamera <-> DG1", MrzNfcVerifier.verify(new String[]{p1, p2}, buildDg1(p1 + p2), null).ok);

        System.out.println("OCR satırlarından MRZ bulma");
        java.util.List<String> ocr = java.util.Arrays.asList("TÜRKİYE", L1, L2, "ERIKSSON<<ANNA<MARIA<<<<<<");
        String[] found = MrzFinder.find(ocr, false);
        check("kimlik: kısa gelen ad satırı tamamlanır", found != null && found.length == 3 && found[2].equals(L3));
        String[] foundP = MrzFinder.find(java.util.Arrays.asList(p1, p2.substring(0, 20) + " " + p2.substring(20)), true);
        check("pasaport: araya giren boşluk temizlenir", foundP != null && foundP[1].equals(p2));
        check("MRZ yoksa null", MrzFinder.find(java.util.Arrays.asList("MERHABA"), false) == null);

        System.out.println();
        System.out.println("Sonuç: " + passed + " geçti, " + failed + " başarısız");
        if (failed > 0) System.exit(1);
    }

    /** DG1 = 61 LL 5F1F LL <MRZ> */
    static byte[] buildDg1(String mrz90) {
        byte[] mrz = mrz90.getBytes(StandardCharsets.US_ASCII);
        int inner = 3 + mrz.length;               // 5F 1F LL + MRZ
        byte[] out = new byte[2 + inner];
        out[0] = 0x61;
        out[1] = (byte) inner;
        out[2] = 0x5F; out[3] = 0x1F; out[4] = (byte) mrz.length;
        System.arraycopy(mrz, 0, out, 5, mrz.length);
        return out;
    }
}
