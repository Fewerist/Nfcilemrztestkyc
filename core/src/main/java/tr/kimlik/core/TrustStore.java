package tr.kimlik.core;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSProcessable;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Güven kökleri. YALNIZCA uygulamayı derleyen kişinin koyduğu dosyalardan beslenir;
 * çipten gelen hiçbir sertifika buraya eklenmez.
 */
public final class TrustStore {
    public final List<X509Certificate> anchors = new ArrayList<>();
    public final List<X509CRL> crls = new ArrayList<>();
    private final List<X509Certificate> listSigners = new ArrayList<>();

    /** ICAO Master List imzacısını veren BM kök sertifikalarının (kendinden imzalı ve bağlantı) SHA-256 izleri. */
    public static final java.util.Set<String> UN_CSCA = new java.util.HashSet<>(java.util.Arrays.asList(
            "920693CD1283824FFDF48A3579FC35528122F3DE46BAB2ECDAEF402DB6D92E4E",
            "3F94AFE11C3BBC95F73BBDB6B500F6624DD1B569007CF4F7841DC63FACC75BFC"));

    /**
     * Kullanıcının telefondan seçtiği liste için: yalnızca imzacısı, parmak izi uygulamaya
     * gömülü köklerden birine bağlanan Master List kabul edilir. Reddedilirse hiçbir şey eklenmez.
     */
    public void loadPinnedMasterList(byte[] data, java.util.Set<String> pins, java.util.Date now) throws Exception {
        TrustStore candidate = new TrustStore();
        candidate.loadMasterList(data);
        for (X509Certificate signer : candidate.listSigners) {
            signer.checkValidity(now);
            boolean chained = false;
            for (X509Certificate root : candidate.anchors) {
                if (!pins.contains(sha256(root))
                        || !root.getSubjectX500Principal().equals(signer.getIssuerX500Principal())) continue;
                try {
                    signer.verify(root.getPublicKey(), Crypto.PROVIDER);
                    chained = true;
                } catch (Exception ignored) { }
            }
            if (!chained) throw new SecurityException("Liste ICAO tarafından imzalanmamış; reddedildi");
        }
        anchors.addAll(candidate.anchors);
    }

    static String sha256(X509Certificate c) throws Exception {
        StringBuilder s = new StringBuilder();
        for (byte b : java.security.MessageDigest.getInstance("SHA-256").digest(c.getEncoded()))
            s.append(String.format("%02X", b & 0xFF));
        return s.toString();
    }

    /** .cer/.crt/.der/.pem, .crl veya ICAO Master List (.ml) */
    public void load(String fileName, byte[] data) throws Exception {
        String n = fileName.toLowerCase(java.util.Locale.ROOT);
        CertificateFactory cf = CertificateFactory.getInstance("X.509", Crypto.PROVIDER);
        if (n.endsWith(".ml")) loadMasterList(data);
        else if (n.endsWith(".ldif")) loadCrlsFromLdif(data, cf);
        else if (n.endsWith(".crl")) crls.add((X509CRL) cf.generateCRL(new ByteArrayInputStream(data)));
        else {
            Collection<? extends java.security.cert.Certificate> certs =
                    cf.generateCertificates(new ByteArrayInputStream(data));
            if (certs.isEmpty()) throw new IllegalArgumentException("Sertifika yok: " + fileName);
            for (java.security.cert.Certificate c : certs) anchors.add((X509Certificate) c);
        }
    }

    /**
     * ICAO PKD'nin "DSC ve CRL" LDIF dosyasından YALNIZCA iptal listelerini alır. İçindeki
     * sertifikalar güven kökü yapılmaz. CRL'ler kullanılırken CSCA imzasıyla doğrulanır.
     */
    private void loadCrlsFromLdif(byte[] data, CertificateFactory cf) throws Exception {
        java.io.BufferedReader in = new java.io.BufferedReader(new java.io.InputStreamReader(
                new ByteArrayInputStream(data), java.nio.charset.StandardCharsets.UTF_8));
        String prefix = "certificateRevocationList;binary::";
        StringBuilder value = null;
        int found = 0;
        for (String line = in.readLine(); ; line = in.readLine()) {
            if (value != null && line != null && line.startsWith(" ")) { // LDIF devam satırı
                value.append(line, 1, line.length());
                continue;
            }
            if (value != null) {
                byte[] der = org.bouncycastle.util.encoders.Base64.decode(value.toString().trim());
                try {
                    crls.add((X509CRL) cf.generateCRL(new ByteArrayInputStream(der)));
                    found++;
                } catch (java.security.cert.CRLException ignored) {
                    // tek bozuk kayıt diğer ülkeleri etkilemesin; eksik CRL sonucu "KISMEN" yapar
                }
                value = null;
            }
            if (line == null) break;
            if (line.startsWith(prefix)) value = new StringBuilder(line.substring(prefix.length()));
        }
        if (found == 0) throw new IllegalArgumentException("LDIF içinde iptal listesi yok");
    }

    /**
     * Master List'in imzası bütünlük için denetlenir. Listenin KİMDEN geldiği bundan anlaşılmaz:
     * dosyayı resmi kaynaktan indirip parmak izini karşılaştırmak derleyenin sorumluluğudur.
     */
    private void loadMasterList(byte[] data) throws Exception {
        CMSSignedData cms = new CMSSignedData(data);
        // Sağlık (aşı sertifikası) listeleri gibi başka listeler kimlik için güven kökü olamaz.
        if (!"2.23.136.1.1.2".equals(cms.getSignedContentTypeOID()))
            throw new SecurityException("Bu dosya kimlik/pasaport CSCA Master List'i değil");
        boolean signed = false;
        for (SignerInformation s : cms.getSignerInfos().getSigners()) {
            @SuppressWarnings("unchecked")
            Collection<X509CertificateHolder> m = cms.getCertificates().getMatches(s.getSID());
            if (m.isEmpty() || !s.verify(new JcaSimpleSignerInfoVerifierBuilder()
                    .setProvider(Crypto.PROVIDER).build(m.iterator().next())))
                throw new SecurityException("Master List imzası geçersiz");
            listSigners.add(new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
                    .setProvider(Crypto.PROVIDER).getCertificate(m.iterator().next()));
            signed = true;
        }
        if (!signed) throw new SecurityException("Master List imzasız");
        CMSProcessable content = cms.getSignedContent();
        ASN1Sequence list = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray((byte[]) content.getContent()));
        ASN1Set certs = ASN1Set.getInstance(list.getObjectAt(1));
        CertificateFactory cf = CertificateFactory.getInstance("X.509", Crypto.PROVIDER);
        for (ASN1Encodable e : certs) {
            byte[] der = Certificate.getInstance(e).getEncoded("DER");
            anchors.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
        }
    }
}
