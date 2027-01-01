package tr.kimlik.core;

import java.nio.charset.StandardCharsets;
import java.util.Calendar;
import java.util.GregorianCalendar;

/** DG1 içindeki makine okunur bölge (TD1 kimlik, TD2, TD3 pasaport). */
public final class Mrz {
    public final String documentCode, issuingState, documentNumber, nationality,
            birthDate, sex, expiryDate, surname, givenNames, optionalData;
    public final boolean checkDigitsValid;

    private Mrz(String code, String state, String number, String nat, String dob, String sex,
                String exp, String names, String optional, boolean valid) {
        this.documentCode = strip(code);
        this.issuingState = strip(state);
        this.documentNumber = strip(number);
        this.nationality = strip(nat);
        this.birthDate = dob;
        this.sex = strip(sex);
        this.expiryDate = exp;
        int sep = names.indexOf("<<");
        this.surname = (sep < 0 ? names : names.substring(0, sep)).replace('<', ' ').trim();
        this.givenNames = sep < 0 ? "" : names.substring(sep + 2).replace('<', ' ').trim();
        this.optionalData = strip(optional);
        this.checkDigitsValid = valid;
    }

    private static String strip(String s) { return s.replace("<", "").trim(); }

    public static Mrz fromDg1(byte[] dg1) {
        Tlv outer = Tlv.parse(dg1);
        if (outer.tag != 0x61) throw new IllegalArgumentException("DG1 etiketi hatalı");
        Tlv inner = Tlv.parse(outer.value);
        if (inner.tag != 0x5F1F) throw new IllegalArgumentException("MRZ etiketi yok");
        return parse(new String(inner.value, StandardCharsets.US_ASCII));
    }

    public static Mrz parse(String m) {
        if (!m.matches("[A-Z0-9<]+")) throw new IllegalArgumentException("MRZ geçersiz karakter içeriyor");
        if (m.length() == 90) { // TD1
            String a = m.substring(0, 30), b = m.substring(30, 60), c = m.substring(60);
            String number = a.substring(5, 14), optional = a.substring(15, 30);
            String numberCheck = a.substring(14, 15);
            if (numberCheck.equals("<")) { // 9 karakterden uzun belge numarası
                int end = optional.indexOf('<');
                if (end < 1) end = optional.length();
                number = number + optional.substring(0, end - 1);
                numberCheck = optional.substring(end - 1, end);
                optional = optional.substring(end);
            }
            boolean valid = ok(number, numberCheck)
                    && ok(b.substring(0, 6), b.substring(6, 7))
                    && ok(b.substring(8, 14), b.substring(14, 15))
                    && ok(a.substring(5, 30) + b.substring(0, 7) + b.substring(8, 15) + b.substring(18, 29), b.substring(29));
            return new Mrz(a.substring(0, 2), a.substring(2, 5), number, b.substring(15, 18),
                    b.substring(0, 6), b.substring(7, 8), b.substring(8, 14), c, optional, valid);
        }
        if (m.length() == 88 || m.length() == 72) { // TD3 / TD2
            int n = m.length() / 2;
            String a = m.substring(0, n), b = m.substring(n);
            String composite = b.substring(0, 10) + b.substring(13, 20) + b.substring(21, n - 1);
            boolean valid = ok(b.substring(0, 9), b.substring(9, 10))
                    && ok(b.substring(13, 19), b.substring(19, 20))
                    && ok(b.substring(21, 27), b.substring(27, 28))
                    && ok(composite, b.substring(n - 1));
            return new Mrz(a.substring(0, 2), a.substring(2, 5), b.substring(0, 9), b.substring(10, 13),
                    b.substring(13, 19), b.substring(20, 21), b.substring(21, 27), a.substring(5),
                    n == 44 ? b.substring(28, 42) : b.substring(28, 35), valid);
        }
        throw new IllegalArgumentException("Bilinmeyen MRZ uzunluğu: " + m.length());
    }

    private static boolean ok(String data, String digit) {
        return digit.equals(String.valueOf(checkDigit(data)));
    }

    public static int checkDigit(String s) {
        int[] w = {7, 3, 1};
        int sum = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            int v = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'A' && ch <= 'Z' ? ch - 'A' + 10 : 0;
            sum += v * w[i % 3];
        }
        return sum % 10;
    }

    /** "gg.aa.yyyy" biçimini MRZ'nin YYAAGG biçimine çevirir. Geçersiz tarih hata verir. */
    public static String toMrzDate(String text) {
        String t = text.trim();
        if (!t.matches("\\d{2}[./-]?\\d{2}[./-]?\\d{4}"))
            throw new IllegalArgumentException("Tarihi GG.AA.YYYY olarak girin");
        String d = t.replaceAll("\\D", "");
        int day = Integer.parseInt(d.substring(0, 2)), month = Integer.parseInt(d.substring(2, 4)),
                year = Integer.parseInt(d.substring(4));
        GregorianCalendar c = new GregorianCalendar();
        c.clear();
        c.setLenient(false);
        c.set(year, month - 1, day);
        c.get(Calendar.YEAR); // geçersiz tarihte IllegalArgumentException
        return d.substring(6) + d.substring(2, 4) + d.substring(0, 2);
    }
}
