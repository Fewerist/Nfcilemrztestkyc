package tr.kimlik.mrz;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * ICAO 9303 Part 11, BAC anahtar türetme (K.seed -> K.ENC / K.MAC).
 * Yalnızca anahtar üretimi; APDU akışı (GET CHALLENGE / EXTERNAL AUTHENTICATE)
 * Android tarafında JMRTD kütüphanesi ile yapılır.
 */
public final class BacKeys {

    public final byte[] kSeed;
    public final byte[] kEnc;   // 16 bayt, 2-key 3DES
    public final byte[] kMac;   // 16 bayt, 2-key 3DES

    private BacKeys(byte[] kSeed, byte[] kEnc, byte[] kMac) {
        this.kSeed = kSeed;
        this.kEnc = kEnc;
        this.kMac = kMac;
    }

    /** MRZ bilgisinden (belge no, doğum, son geçerlilik) anahtarları üretir. */
    public static BacKeys fromMrz(MrzData mrz) throws NoSuchAlgorithmException {
        String mrzInfo = mrz.documentNumberWithCheck()
                + mrz.birthDate + CheckDigit.compute(mrz.birthDate)
                + mrz.expiryDate + CheckDigit.compute(mrz.expiryDate);
        return fromMrzInfo(mrzInfo);
    }

    public static BacKeys fromMrzInfo(String mrzInfo) throws NoSuchAlgorithmException {
        byte[] sha1 = MessageDigest.getInstance("SHA-1")
                .digest(mrzInfo.getBytes(StandardCharsets.US_ASCII));
        byte[] kSeed = Arrays.copyOf(sha1, 16);
        byte[] kEnc = kdf(kSeed, 1);
        byte[] kMac = kdf(kSeed, 2);
        return new BacKeys(kSeed, kEnc, kMac);
    }

    /** KDF: SHA-1(K || c) ilk 16 bayt, DES parity ayarlı. c: 1=ENC, 2=MAC. */
    static byte[] kdf(byte[] kSeed, int counter) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        md.update(kSeed);
        md.update(new byte[]{0, 0, 0, (byte) counter});
        byte[] h = Arrays.copyOf(md.digest(), 16);
        adjustParity(h);
        return h;
    }

    static void adjustParity(byte[] key) {
        for (int i = 0; i < key.length; i++) {
            int b = key[i] & 0xFE;
            int bits = Integer.bitCount(b);
            key[i] = (byte) (bits % 2 == 0 ? b | 0x01 : b);
        }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02X", x & 0xFF));
        return sb.toString();
    }

    public String kSeedHex() { return hex(kSeed); }
    public String kEncHex()  { return hex(kEnc); }
    public String kMacHex()  { return hex(kMac); }
}
