package tr.kimlik.verify;

/**
 * T.C. Kimlik No matematiksel doğrulaması.
 * 11 hane, ilk hane 0 olamaz;
 * 10. hane = ((1+3+5+7+9. hanelerin toplamı) * 7 - (2+4+6+8. hanelerin toplamı)) mod 10
 * 11. hane = (ilk 10 hanenin toplamı) mod 10
 */
public final class TcKimlikNo {

    private TcKimlikNo() {}

    public static boolean isValid(String tckn) {
        if (tckn == null || tckn.length() != 11) return false;
        for (int i = 0; i < 11; i++) {
            if (!Character.isDigit(tckn.charAt(i))) return false;
        }
        int[] d = new int[11];
        for (int i = 0; i < 11; i++) d[i] = tckn.charAt(i) - '0';
        if (d[0] == 0) return false;

        int oddSum = d[0] + d[2] + d[4] + d[6] + d[8];   // 1,3,5,7,9. haneler
        int evenSum = d[1] + d[3] + d[5] + d[7];         // 2,4,6,8. haneler
        int d10 = ((oddSum * 7) - evenSum) % 10;
        if (d10 < 0) d10 += 10;
        if (d10 != d[9]) return false;

        int total = 0;
        for (int i = 0; i < 10; i++) total += d[i];
        return total % 10 == d[10];
    }
}
