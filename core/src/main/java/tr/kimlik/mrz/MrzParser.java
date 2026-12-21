package tr.kimlik.mrz;

/**
 * TD1 MRZ ayrıştırıcı (3 satır x 30 karakter).
 * OCR çıktısı genelde boşluk/küçük harf içerir; önce normalize edilir.
 * Tüm check digit'ler ve bileşik (composite) check digit doğrulanır.
 */
public final class MrzParser {

    public static final class ParseException extends Exception {
        public ParseException(String message) { super(message); }
    }

    private MrzParser() {}

    public static MrzData parse(String line1, String line2, String line3) throws ParseException {
        String l1 = normalize(line1), l2 = normalize(line2), l3 = normalize(line3);
        if (l1.length() != 30 || l2.length() != 30 || l3.length() != 30) {
            throw new ParseException("MRZ satırları 30 karakter olmalı (" +
                    l1.length() + "/" + l2.length() + "/" + l3.length() + ")");
        }

        String docNumber = l1.substring(5, 14);
        if (!CheckDigit.verify(docNumber, l1.charAt(14))) {
            throw new ParseException("Belge numarası check digit hatalı");
        }
        String birth = l2.substring(0, 6);
        if (!CheckDigit.verify(birth, l2.charAt(6))) {
            throw new ParseException("Doğum tarihi check digit hatalı");
        }
        String expiry = l2.substring(8, 14);
        if (!CheckDigit.verify(expiry, l2.charAt(14))) {
            throw new ParseException("Geçerlilik tarihi check digit hatalı");
        }
        if (!compositeValid(l1, l2)) {
            throw new ParseException("Bileşik (composite) check digit hatalı");
        }

        String[] names = splitNames(l3);
        return new MrzData(
                l1.substring(0, 2).replace("<", ""),
                l1.substring(2, 5).replace("<", ""),
                docNumber,
                l1.substring(15, 30).replace("<", ""),
                birth,
                l2.substring(7, 8),
                expiry,
                l2.substring(15, 18).replace("<", ""),
                l2.substring(18, 29).replace("<", ""),
                names[0],
                names[1]);
    }

    /** Bileşik check digit: L1[5..29] + L2[0..6] + L2[8..14] + L2[18..28] üzerinden hesaplanır. */
    static boolean compositeValid(String l1, String l2) {
        String composite = l1.substring(5, 30) + l2.substring(0, 7) + l2.substring(8, 15) + l2.substring(18, 29);
        return CheckDigit.verify(composite, l2.charAt(29));
    }

    static String normalize(String raw) {
        if (raw == null) return "";
        return raw.toUpperCase().replace(' ', '<').replaceAll("[^A-Z0-9<]", "<");
    }

    static String[] splitNames(String line3) {
        String[] parts = line3.split("<<", 2);
        String primary = parts[0].replace('<', ' ').trim();
        String secondary = parts.length > 1 ? parts[1].replace('<', ' ').trim() : "";
        return new String[]{primary, secondary};
    }
}
