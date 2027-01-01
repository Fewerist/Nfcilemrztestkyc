package tr.kimlik.core;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** EF.CardAccess ve DG14 içindeki SecurityInfos kümesi. */
public final class SecurityInfos {
    private static final String PACE = "0.4.0.127.0.7.2.2.4.";

    static List<ASN1Sequence> parse(byte[] data) {
        try {
            byte[] der = (data.length > 0 && data[0] == 0x6E) ? Tlv.parse(data).value : data;
            List<ASN1Sequence> out = new ArrayList<>();
            for (ASN1Encodable e : ASN1Set.getInstance(ASN1Primitive.fromByteArray(der)))
                out.add(ASN1Sequence.getInstance(e));
            return out;
        } catch (IOException e) {
            throw new IllegalArgumentException("SecurityInfos bozuk", e);
        }
    }

    private static Set<String> paceInfos(byte[] data) {
        Set<String> out = new TreeSet<>();
        for (ASN1Sequence s : parse(data)) {
            String oid = s.getObjectAt(0).toString();
            // PACEInfo: PACE OID'i + sürüm (alan parametresi bilgisi olanlar hariç)
            if (oid.startsWith(PACE) && oid.substring(PACE.length()).contains(".")) out.add(s.toString());
        }
        return out;
    }

    /**
     * İmzasız EF.CardAccess'in, imzalı DG14 ile aynı PACE seçeneklerini sunduğunu denetler
     * (güvenli bağlantıyı zayıflatma saldırısı). Karşılaştırılacak veri yoksa null.
     */
    public static Check checkDowngrade(byte[] cardAccess, byte[] dg14) {
        if (dg14 == null) return null;
        Set<String> signed = paceInfos(dg14);
        if (signed.isEmpty()) return null;
        if (cardAccess == null || !paceInfos(cardAccess).equals(signed))
            return new Check("pace", Check.Status.FAIL, "Bağlantı ayarları",
                    "Çipin açıkta sunduğu güvenlik ayarları imzalı kopyasıyla uyuşmuyor.");
        return new Check("pace", Check.Status.OK, "Bağlantı ayarları",
                "Güvenli bağlantı ayarları imzalı kopyayla aynı.");
    }

    /** DG14 çip doğrulaması (Chip Authentication) açık anahtarı içeriyor mu? */
    public static boolean supportsChipAuth(byte[] dg14) {
        if (dg14 == null) return false;
        for (ASN1Sequence s : parse(dg14))
            if (s.getObjectAt(0).toString().startsWith("0.4.0.127.0.7.2.2.1.")) return true;
        return false;
    }
}
