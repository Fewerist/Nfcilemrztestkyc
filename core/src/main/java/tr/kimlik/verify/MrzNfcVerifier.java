package tr.kimlik.verify;

import tr.kimlik.mrz.MrzData;
import tr.kimlik.mrz.MrzParser;

import java.util.ArrayList;
import java.util.List;

/**
 * Kameradan okunan MRZ ile NFC çipindeki DG1 (MRZ kopyası) verisini karşılaştırır.
 * Çipin DG1'i BAC/PACE ile açıldığı için, eşleşme başarılıysa çip MRZ'yi bilir;
 * bu karşılaştırma kameradan okunan MRZ'nin gerçekten o çipe ait olduğunu kanıtlar.
 */
public final class MrzNfcVerifier {

    public static final class Result {
        public final boolean ok;
        public final List<String> mismatches;

        Result(boolean ok, List<String> mismatches) {
            this.ok = ok;
            this.mismatches = mismatches;
        }
    }

    private MrzNfcVerifier() {}

    /**
     * @param scannedLines kameradan okunan 3 MRZ satırı
     * @param dg1         NFC'den okunan DG1 dosyasının ham baytları
     * @param tcknFromCard isteğe bağlı: çipte bulunan TCKN (yoksa null)
     */
    public static Result verify(String[] scannedLines, byte[] dg1, String tcknFromCard) {
        List<String> errors = new ArrayList<>();

        MrzData scanned;
        try {
            scanned = MrzParser.parse(scannedLines[0], scannedLines[1], scannedLines[2]);
        } catch (MrzParser.ParseException | RuntimeException e) {
            errors.add("Kameradan okunan MRZ geçersiz: " + e.getMessage());
            return new Result(false, errors);
        }

        String chipMrz;
        try {
            chipMrz = extractMrzFromDg1(dg1);
        } catch (IllegalArgumentException e) {
            errors.add("DG1 okunamadı: " + e.getMessage());
            return new Result(false, errors);
        }
        if (chipMrz.length() != 90) {
            errors.add("DG1 MRZ uzunluğu 90 olmalı, bulunan: " + chipMrz.length());
            return new Result(false, errors);
        }

        MrzData chip;
        try {
            chip = MrzParser.parse(
                    chipMrz.substring(0, 30), chipMrz.substring(30, 60), chipMrz.substring(60, 90));
        } catch (MrzParser.ParseException e) {
            errors.add("Çip DG1 MRZ'si geçersiz: " + e.getMessage());
            return new Result(false, errors);
        }

        // Alan bazında karşılaştırma (tam metin eşleşmesi de kontrol edilir)
        compare(errors, "Belge no", scanned.documentNumber, chip.documentNumber);
        compare(errors, "Doğum tarihi", scanned.birthDate, chip.birthDate);
        compare(errors, "Geçerlilik", scanned.expiryDate, chip.expiryDate);
        compare(errors, "Cinsiyet", scanned.sex, chip.sex);
        compare(errors, "Soyad", scanned.primaryName, chip.primaryName);
        compare(errors, "Ad", scanned.secondaryName, chip.secondaryName);

        if (tcknFromCard != null) {
            if (!TcKimlikNo.isValid(tcknFromCard)) {
                errors.add("Çipteki TC kimlik no matematiksel olarak geçersiz");
            }
            if (scanned.optionalData1 != null && !scanned.optionalData1.isEmpty()
                    && !scanned.optionalData1.contains(tcknFromCard)) {
                errors.add("TC kimlik no, MRZ'deki kimlik no ile eşleşmiyor");
            }
        }

        return new Result(errors.isEmpty(), errors);
    }

    /** DG1: 0x61 { 0x5F 0x1F <MRZ> } BER-TLV yapısından MRZ metnini çıkarır. */
    static String extractMrzFromDg1(byte[] dg1) {
        if (dg1 == null || dg1.length < 4) throw new IllegalArgumentException("boş veri");
        int[] pos = {0};
        expectTag(dg1, pos, 0x61);
        readLength(dg1, pos); // 0x61 uzunluğu
        expectTag(dg1, pos, 0x5F);
        if (dg1[pos[0]++] != 0x1F) throw new IllegalArgumentException("5F1F etiketi yok");
        int len = readLength(dg1, pos);
        if (pos[0] + len > dg1.length) throw new IllegalArgumentException("uzunluk taşması");
        return new String(dg1, pos[0], len, java.nio.charset.StandardCharsets.US_ASCII);
    }

    private static void expectTag(byte[] b, int[] pos, int tag) {
        if ((b[pos[0]] & 0xFF) != tag) {
            throw new IllegalArgumentException(String.format("beklenen etiket %02X", tag));
        }
        pos[0]++;
    }

    private static int readLength(byte[] b, int[] pos) {
        int first = b[pos[0]++] & 0xFF;
        if (first < 0x80) return first;
        int n = first & 0x7F;
        int len = 0;
        for (int i = 0; i < n; i++) len = (len << 8) | (b[pos[0]++] & 0xFF);
        return len;
    }

    private static void compare(List<String> errors, String field, String a, String b) {
        if (a == null || !a.equals(b)) {
            errors.add(field + " eşleşmiyor (kamera: " + a + ", çip: " + b + ")");
        }
    }
}
