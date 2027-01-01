package tr.kimlik.core;

import java.util.Arrays;

/** Sınır denetimli, küçük BER-TLV okuyucu (çipten gelen veri güvenilmezdir). */
public final class Tlv {
    public final int tag;
    public final byte[] value;

    private Tlv(int tag, byte[] value) { this.tag = tag; this.value = value; }

    public static Tlv parse(byte[] d) {
        try {
            int i = 0;
            int tag = d[i++] & 0xFF;
            if ((tag & 0x1F) == 0x1F) tag = (tag << 8) | (d[i++] & 0xFF);
            int len = d[i++] & 0xFF;
            if (len > 0x80) {
                int n = len & 0x7F;
                if (n > 3) throw new IllegalArgumentException("TLV uzunluğu çok büyük");
                len = 0;
                while (n-- > 0) len = (len << 8) | (d[i++] & 0xFF);
            } else if (len == 0x80) {
                throw new IllegalArgumentException("Belirsiz uzunluk");
            }
            if (len != d.length - i) throw new IllegalArgumentException("TLV uzunluğu tutarsız");
            return new Tlv(tag, Arrays.copyOfRange(d, i, i + len));
        } catch (ArrayIndexOutOfBoundsException e) {
            throw new IllegalArgumentException("Bozuk TLV", e);
        }
    }
}
