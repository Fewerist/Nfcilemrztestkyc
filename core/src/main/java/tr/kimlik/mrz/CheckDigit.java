package tr.kimlik.mrz;

/**
 * ICAO 9303 check digit hesaplama (ağırlıklar 7, 3, 1 tekrarlı).
 * Karakter değerleri: 0-9 -> 0-9, A-Z -> 10-35, '<' -> 0.
 */
public final class CheckDigit {

    private static final int[] WEIGHTS = {7, 3, 1};

    private CheckDigit() {}

    public static int value(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
        if (c == '<') return 0;
        throw new IllegalArgumentException("Geçersiz MRZ karakteri: " + c);
    }

    public static char compute(String data) {
        int sum = 0;
        for (int i = 0; i < data.length(); i++) {
            sum += value(data.charAt(i)) * WEIGHTS[i % 3];
        }
        return (char) ('0' + (sum % 10));
    }

    public static boolean verify(String data, char expected) {
        return compute(data) == expected;
    }
}
