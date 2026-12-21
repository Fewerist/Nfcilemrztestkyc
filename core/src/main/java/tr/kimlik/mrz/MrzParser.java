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

    /** TD3 (pasaport, 2 x 44 karakter). Kişisel numara optionalData1 alanına yazılır. */
    public static MrzData parseTd3(String line1, String line2) throws ParseException {
        String l1 = normalize(line1), l2 = normalize(line2);
        if (l1.length() != 44 || l2.length() != 44) {
            throw new ParseException("Pasaport MRZ satırları 44 karakter olmalı (" +
                    l1.length() + "/" + l2.length() + ")");
        }
        if (l1.charAt(0) != 'P') throw new ParseException("Pasaport MRZ'si P ile başlamalı");

        String docNumber = l2.substring(0, 9);
        if (!CheckDigit.verify(docNumber, l2.charAt(9))) {
            throw new ParseException("Belge numarası check digit hatalı");
        }
        String birth = l2.substring(13, 19);
        if (!CheckDigit.verify(birth, l2.charAt(19))) {
            throw new ParseException("Doğum tarihi check digit hatalı");
        }
        String expiry = l2.substring(21, 27);
        if (!CheckDigit.verify(expiry, l2.charAt(27))) {
            throw new ParseException("Geçerlilik tarihi check digit hatalı");
        }
        String personal = l2.substring(28, 42);
        boolean emptyPersonal = personal.replace("<", "").isEmpty() && l2.charAt(42) == '<';
        if (!emptyPersonal && !CheckDigit.verify(personal, l2.charAt(42))) {
            throw new ParseException("Kişisel numara check digit hatalı");
        }
        String composite = l2.substring(0, 10) + l2.substring(13, 20) + l2.substring(21, 43);
        if (!CheckDigit.verify(composite, l2.charAt(43))) {
            throw new ParseException("Bileşik (composite) check digit hatalı");
        }

        String[] names = splitNames(l1.substring(5));
        return new MrzData(
                l1.substring(0, 2).replace("<", ""),
                l1.substring(2, 5).replace("<", ""),
                docNumber,
                personal.replace("<", ""),
                birth,
                l2.substring(20, 21),
                expiry,
                l2.substring(10, 13).replace("<", ""),
                "",
                names[0],
                names[1]);
    }

    /** Satır sayısına göre TD1 (3 satır) veya TD3 (2 satır) olarak ayrıştırır. */
    public static MrzData parseLines(String[] lines) throws ParseException {
        if (lines != null && lines.length == 3) return parse(lines[0], lines[1], lines[2]);
        if (lines != null && lines.length == 2) return parseTd3(lines[0], lines[1]);
        throw new ParseException("MRZ 2 veya 3 satır olmalı");
    }

    /** Bitişik MRZ metnini satırlara böler: 90 karakter TD1, 88 karakter TD3. */
    public static String[] split(String mrz) throws ParseException {
        if (mrz != null && mrz.length() == 90) {
            return new String[]{mrz.substring(0, 30), mrz.substring(30, 60), mrz.substring(60)};
        }
        if (mrz != null && mrz.length() == 88) {
            return new String[]{mrz.substring(0, 44), mrz.substring(44)};
        }
        throw new ParseException("MRZ uzunluğu 90 veya 88 olmalı");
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
