package tr.kimlik.core;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** ICAO 9303-11 Pasif Kimlik Doğrulama: imza, sertifika zinciri, iptal, veri özetleri. */
public final class PassiveAuth {
    static final String LDS_SECURITY_OBJECT = "2.23.136.1.1.1";

    public static final class Sod {
        public final Map<Integer, byte[]> hashes = new TreeMap<>();
        String digestOid;
        SignerInformation signer;
        X509Certificate dsc;
        public Date signingTime; // yoksa null

        public boolean lists(int dg) { return hashes.containsKey(dg); }
    }

    /** SOD'yi çözer ve belge imzacısının (DSC) imzasını doğrular. Hatalıysa istisna atar. */
    public static Sod verifySignature(byte[] efSod) throws Exception {
        Tlv t = Tlv.parse(efSod);
        if (t.tag != 0x77) throw new SecurityException("EF.SOD etiketi hatalı");
        CMSSignedData cms = new CMSSignedData(t.value);
        if (!LDS_SECURITY_OBJECT.equals(cms.getSignedContentTypeOID()))
            throw new SecurityException("İmzalı içerik türü beklenen LDSSecurityObject değil");
        Collection<SignerInformation> signers = cms.getSignerInfos().getSigners();
        if (signers.size() != 1) throw new SecurityException("SOD tam olarak bir imza içermeli");

        Sod sod = new Sod();
        sod.signer = signers.iterator().next();
        if (sod.signer.getSignedAttributes() == null)
            throw new SecurityException("İmzalı öznitelikler eksik");
        @SuppressWarnings("unchecked")
        Collection<X509CertificateHolder> m = cms.getCertificates().getMatches(sod.signer.getSID());
        if (m.size() != 1) throw new SecurityException("İmzacı sertifikası SOD içinde bulunamadı");
        X509CertificateHolder holder = m.iterator().next();
        sod.dsc = (X509Certificate) CertificateFactory.getInstance("X.509", Crypto.PROVIDER)
                .generateCertificate(new ByteArrayInputStream(holder.getEncoded()));

        // Sertifikanın geçerlilik süresi burada değil, zincir adımında denetlenir.
        if (!sod.signer.verify(new JcaSimpleSignerInfoVerifierBuilder()
                .setProvider(Crypto.PROVIDER).build(sod.dsc.getPublicKey())))
            throw new SecurityException("SOD imzası doğrulanamadı");

        org.bouncycastle.asn1.cms.Attribute time = sod.signer.getSignedAttributes()
                .get(org.bouncycastle.asn1.cms.CMSAttributes.signingTime);
        if (time != null)
            sod.signingTime = org.bouncycastle.asn1.cms.Time.getInstance(time.getAttrValues().getObjectAt(0)).getDate();

        ASN1Sequence lds = ASN1Sequence.getInstance(
                ASN1Primitive.fromByteArray((byte[]) cms.getSignedContent().getContent()));
        sod.digestOid = ASN1ObjectIdentifier.getInstance(
                ASN1Sequence.getInstance(lds.getObjectAt(1)).getObjectAt(0)).getId();
        for (ASN1Encodable e : ASN1Sequence.getInstance(lds.getObjectAt(2))) {
            ASN1Sequence pair = ASN1Sequence.getInstance(e);
            int dg = ASN1Integer.getInstance(pair.getObjectAt(0)).intValueExact();
            if (dg < 1 || dg > 16 || sod.hashes.put(dg,
                    ASN1OctetString.getInstance(pair.getObjectAt(1)).getOctets()) != null)
                throw new SecurityException("SOD veri grubu listesi bozuk");
        }
        if (!sod.lists(1)) throw new SecurityException("SOD içinde DG1 yok");
        return sod;
    }

    /** İmzacı sertifikasının teknik dökümü. Kart sahibine ait bilgi içermez. */
    public static String describeSigner(Sod sod, TrustStore store) {
        X509Certificate d = sod.dsc;
        StringBuilder s = new StringBuilder();
        s.append("DSC: ").append(d.getSubjectX500Principal().getName())
                .append("\nVeren: ").append(d.getIssuerX500Principal().getName())
                .append("\nGeçerlilik: ").append(day(d.getNotBefore())).append(" - ").append(day(d.getNotAfter()))
                .append("\nİmza: ").append(d.getSigAlgName())
                .append("\nVeren anahtar kimliği: ").append(keyId(d, "2.5.29.35"))
                .append("\nYüklü kök sayısı: ").append(store.anchors.size());
        int sameName = 0;
        for (X509Certificate a : store.anchors) {
            boolean name = a.getSubjectX500Principal().equals(d.getIssuerX500Principal());
            String c = country(a), dc = country(d);
            if (!name && (c == null || dc == null || !c.equalsIgnoreCase(dc))) continue;
            if (name) sameName++;
            boolean signs;
            try {
                d.verify(a.getPublicKey(), Crypto.PROVIDER);
                signs = true;
            } catch (Exception e) {
                signs = false;
            }
            s.append("\n* ").append(a.getSubjectX500Principal().getName())
                    .append(" | ").append(day(a.getNotBefore())).append(" - ").append(day(a.getNotAfter()))
                    .append(" | anahtar ").append(keyId(a, "2.5.29.14"))
                    .append(" | ad ").append(name ? "uyuyor" : "farklı")
                    .append(" | imza ").append(signs ? "uyuyor" : "uymuyor")
                    .append(" | CA ").append(a.getBasicConstraints() >= 0);
        }
        return s.append("\nAynı adlı kök: ").append(sameName).toString();
    }

    private static String day(Date d) {
        return new java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.ROOT).format(d);
    }

    /** Anahtar kimliği uzantısının ham değeri (son 20 bayta kadar). */
    private static String keyId(X509Certificate c, String oid) {
        byte[] v = c.getExtensionValue(oid);
        if (v == null) return "yok";
        StringBuilder s = new StringBuilder();
        for (int i = Math.max(0, v.length - 20); i < v.length; i++) s.append(String.format("%02X", v[i] & 0xFF));
        return s.toString();
    }

    /** Zincir, ülke, iptal ve algoritma kontrolleri. */
    public static List<Check> checkTrust(Sod sod, TrustStore store, String mrzState, Date now) {
        List<Check> out = new ArrayList<>();
        X509Certificate dsc = sod.dsc;
        Date signedAt = sod.signingTime != null ? sod.signingTime : dsc.getNotBefore();

        X509Certificate csca = null;
        String why = "Belgeyi imzalayan sertifika, uygulamadaki hiçbir resmi ülke sertifikasına (CSCA) bağlanmıyor. "
                + "Sahte bir çip de olabilir, ilgili ülkenin güncel sertifikası uygulamaya eklenmemiş de olabilir.";
        for (X509Certificate a : store.anchors) {
            if (!a.getSubjectX500Principal().equals(dsc.getIssuerX500Principal())) continue;
            try {
                dsc.verify(a.getPublicKey(), Crypto.PROVIDER);
            } catch (Exception e) {
                continue;
            }
            if (a.getBasicConstraints() < 0) { why = "Kök sertifika bir sertifika otoritesi değil."; continue; }
            try {
                a.checkValidity(signedAt);
                dsc.checkValidity(signedAt);
            } catch (Exception e) {
                why = "Sertifikalar, belgenin imzalandığı tarihte geçerli değildi.";
                continue;
            }
            csca = a;
            break;
        }
        boolean[] usage = dsc.getKeyUsage();
        if (dsc.getBasicConstraints() >= 0 || (usage != null && !usage[0])) {
            out.add(new Check("zincir", Check.Status.FAIL, "Sertifika zinciri",
                    "İmzacı sertifikası belge imzalamak için yetkilendirilmemiş."));
            return out;
        }
        if (csca == null) {
            out.add(new Check("zincir", Check.Status.UNKNOWN, "Sertifika zinciri", why));
            return out;
        }
        out.add(new Check("zincir", Check.Status.OK, "Sertifika zinciri",
                "İmza, güvenilen ülke sertifikasına kadar doğrulandı: " + csca.getSubjectX500Principal().getName()));

        // Başka bir ülkenin gerçek imza anahtarıyla üretilmiş belgeyi yakalar.
        String cscaC = country(csca), dscC = country(dsc), expected = alpha2(mrzState);
        if (cscaC == null || expected == null) {
            out.add(new Check("ulke", Check.Status.UNKNOWN, "İmzalayan ülke",
                    "Sertifikanın ülkesi belgedeki ülke koduyla (" + mrzState + ") eşleştirilemedi."));
        } else if (!cscaC.equalsIgnoreCase(expected) || (dscC != null && !dscC.equalsIgnoreCase(expected))) {
            out.add(new Check("ulke", Check.Status.FAIL, "İmzalayan ülke",
                    "Belge " + mrzState + " ülkesine ait görünüyor ama imza " + cscaC + " sertifikasından geliyor."));
        } else {
            out.add(new Check("ulke", Check.Status.OK, "İmzalayan ülke",
                    "İmzayı atan ülke, belgeyi veren ülkeyle aynı (" + mrzState + ")."));
        }

        out.add(revocation(store, csca, dsc, now));

        String d = sod.digestOid;
        boolean weak = d.equals("1.3.14.3.2.26")
                || (dsc.getPublicKey() instanceof RSAPublicKey
                && ((RSAPublicKey) dsc.getPublicKey()).getModulus().bitLength() < 2048);
        if (weak) out.add(new Check("algoritma", Check.Status.WARN, "Şifreleme gücü",
                "Belge eski/zayıf bir algoritma (SHA-1 veya kısa RSA) kullanıyor."));
        return out;
    }

    private static Check revocation(TrustStore store, X509Certificate csca, X509Certificate dsc, Date now) {
        boolean current = false, found = false;
        for (X509CRL crl : store.crls) {
            if (!crl.getIssuerX500Principal().equals(csca.getSubjectX500Principal())) continue;
            // Ülke anahtar yenilediğinde CRL, aynı adlı daha yeni CSCA ile imzalanır.
            if (!signedByCountry(crl, store, csca)) continue;
            found = true;
            if (crl.getRevokedCertificate(dsc.getSerialNumber()) != null)
                return new Check("iptal", Check.Status.FAIL, "İptal listesi",
                        "Bu belgeyi imzalayan sertifika ülke tarafından İPTAL EDİLMİŞ.");
            if (crl.getNextUpdate() != null && crl.getNextUpdate().after(now)) current = true;
        }
        if (current) return new Check("iptal", Check.Status.OK, "İptal listesi",
                "İmzacı sertifikası güncel iptal listesinde yok.");
        return new Check("iptal", Check.Status.WARN, "İptal listesi", found
                ? "İptal listesinin süresi geçmiş; yakın tarihli iptaller görülemez."
                : "Bu ülkeye ait iptal listesi (CRL) yüklü değil; iptal durumu bilinmiyor.");
    }

    private static boolean signedByCountry(X509CRL crl, TrustStore store, X509Certificate csca) {
        for (X509Certificate a : store.anchors) {
            if (a.getBasicConstraints() < 0
                    || !a.getSubjectX500Principal().equals(csca.getSubjectX500Principal())) continue;
            try {
                crl.verify(a.getPublicKey(), Crypto.PROVIDER);
                return true;
            } catch (Exception ignored) { }
        }
        return false;
    }

    /** Listedeki her veri grubu özetle eşleşmeli; listede olmayan veri kabul edilmez. */
    public static Check checkIntegrity(Sod sod, Map<Integer, byte[]> dataGroups) {
        try {
            MessageDigest md = MessageDigest.getInstance(sod.digestOid, Crypto.PROVIDER);
            for (Map.Entry<Integer, byte[]> e : dataGroups.entrySet()) {
                byte[] expected = sod.hashes.get(e.getKey());
                if (expected == null || !MessageDigest.isEqual(expected, md.digest(e.getValue())))
                    return new Check("butunluk", Check.Status.FAIL, "Veri bütünlüğü",
                            "DG" + e.getKey() + " imzalanan veriyle uyuşmuyor: çipteki bilgi sonradan değiştirilmiş.");
            }
        } catch (Exception e) {
            return new Check("butunluk", Check.Status.UNKNOWN, "Veri bütünlüğü",
                    "Özet algoritması desteklenmiyor: " + sod.digestOid);
        }
        List<String> missing = new ArrayList<>();
        for (int dg : sod.hashes.keySet()) {
            // DG3/DG4 (parmak izi, iris) yalnızca yetkili devlet terminallerine açıktır.
            if (dg != 3 && dg != 4 && !dataGroups.containsKey(dg)) missing.add("DG" + dg);
        }
        if (!missing.isEmpty()) return new Check("butunluk", Check.Status.UNKNOWN, "Veri bütünlüğü",
                "İmzada listelenen şu veriler okunamadı: " + missing);
        return new Check("butunluk", Check.Status.OK, "Veri bütünlüğü",
                "Okunan tüm veriler imzalandığı haliyle duruyor (DG" + dataGroups.keySet() + ").");
    }

    private static String country(X509Certificate c) {
        RDN[] r = X500Name.getInstance(c.getSubjectX500Principal().getEncoded()).getRDNs(BCStyle.C);
        return r.length == 0 ? null : r[0].getFirst().getValue().toString();
    }

    /** MRZ 3 harfli (ICAO) kodunu sertifikadaki 2 harfli koda çevirir. */
    static String alpha2(String a3) {
        if ("D".equals(a3)) return "DE";
        for (String a2 : java.util.Locale.getISOCountries()) {
            try {
                if (new java.util.Locale("", a2).getISO3Country().equals(a3)) return a2;
            } catch (java.util.MissingResourceException ignored) { }
        }
        return null;
    }
}
