package tr.kimlik.core;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.signers.ISO9796d2Signer;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

import static org.junit.Assert.*;

public class VerifierTest {
    static final Date NOW = new Date(1_798_790_400_000L); // 2027-01-01
    static final Date PAST = new Date(1_600_000_000_000L), FUTURE = new Date(2_000_000_000_000L);

    static KeyPair cscaKey, dscKey, aaRsa, aaEc, evilKey;
    static X509Certificate csca, dsc;

    static KeyPair rsa(int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA", Crypto.PROVIDER);
        g.initialize(bits);
        return g.generateKeyPair();
    }

    static X509Certificate cert(String subject, PublicKey pub, String issuer, PrivateKey signKey, boolean ca) throws Exception {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(new X500Name(issuer),
                BigInteger.valueOf(System.nanoTime()), PAST, FUTURE, new X500Name(subject), pub);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        return new JcaX509CertificateConverter().setProvider(Crypto.PROVIDER).getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(Crypto.PROVIDER).build(signKey)));
    }

    @BeforeClass public static void keys() throws Exception {
        cscaKey = rsa(3072);
        dscKey = rsa(2048);
        aaRsa = rsa(2048);
        evilKey = rsa(2048);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC", Crypto.PROVIDER);
        ec.initialize(new ECGenParameterSpec("brainpoolP256r1"));
        aaEc = ec.generateKeyPair();
        csca = cert("C=TR,CN=Test CSCA", cscaKey.getPublic(), "C=TR,CN=Test CSCA", cscaKey.getPrivate(), true);
        dsc = cert("C=TR,CN=Test DS", dscKey.getPublic(), "C=TR,CN=Test CSCA", cscaKey.getPrivate(), false);
    }

    static byte[] tlv(int tag, byte[] v) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        if (tag > 0xFF) o.write(tag >> 8);
        o.write(tag);
        if (v.length < 128) o.write(v.length);
        else { o.write(0x82); o.write(v.length >> 8); o.write(v.length); }
        o.write(v, 0, v.length);
        return o.toByteArray();
    }

    static String mrz(String state, String number, String dob, String exp) {
        String a = "I<" + state + number + Mrz.checkDigit(number) + "<<<<<<<<<<<<<<<";
        String b = dob + Mrz.checkDigit(dob) + "F" + exp + Mrz.checkDigit(exp) + "TUR<<<<<<<<<<<";
        String comp = a.substring(5, 30) + b.substring(0, 7) + b.substring(8, 15) + b.substring(18, 29);
        return a + b + Mrz.checkDigit(comp) + "ORNEK<<AYSE<<<<<<<<<<<<<<<<<<<";
    }

    static byte[] dg1(String m) { return tlv(0x61, tlv(0x5F1F, m.getBytes(StandardCharsets.US_ASCII))); }

    static byte[] sod(Map<Integer, byte[]> dgs, X509Certificate signerCert, PrivateKey signer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        ASN1EncodableVector hashes = new ASN1EncodableVector();
        for (Map.Entry<Integer, byte[]> e : dgs.entrySet())
            hashes.add(new DERSequence(new ASN1Encodable[]{new ASN1Integer(e.getKey()), new DEROctetString(md.digest(e.getValue()))}));
        byte[] lds = new DERSequence(new ASN1Encodable[]{new ASN1Integer(0),
                new AlgorithmIdentifier(new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1")),
                new DERSequence(hashes)}).getEncoded("DER");
        CMSSignedDataGenerator g = new CMSSignedDataGenerator();
        ContentSigner cs = new JcaContentSignerBuilder("SHA256withRSA").setProvider(Crypto.PROVIDER).build(signer);
        g.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().setProvider(Crypto.PROVIDER).build()).build(cs, signerCert));
        g.addCertificate(new JcaX509CertificateHolder(signerCert));
        return tlv(0x77, g.generate(new CMSProcessableByteArray(
                new ASN1ObjectIdentifier("2.23.136.1.1.1"), lds), true).getEncoded());
    }

    static byte[] crl(BigInteger revoked) throws Exception {
        X509v2CRLBuilder b = new X509v2CRLBuilder(new X500Name("C=TR,CN=Test CSCA"), PAST);
        b.setNextUpdate(FUTURE);
        if (revoked != null) b.addCRLEntry(revoked, PAST, 0);
        return b.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(Crypto.PROVIDER)
                .build(cscaKey.getPrivate())).getEncoded();
    }

    static TrustStore store(BigInteger revoked) throws Exception {
        TrustStore s = new TrustStore();
        s.load("csca.cer", csca.getEncoded());
        s.load("tr.crl", crl(revoked));
        return s;
    }

    static byte[] signRsaAa(PrivateKey k, byte[] challenge) throws Exception {
        RSAPrivateCrtKey c = (RSAPrivateCrtKey) k;
        ISO9796d2Signer s = new ISO9796d2Signer(new RSAEngine(), new SHA256Digest(), false);
        s.init(true, new RSAPrivateCrtKeyParameters(c.getModulus(), c.getPublicExponent(), c.getPrivateExponent(),
                c.getPrimeP(), c.getPrimeQ(), c.getPrimeExponentP(), c.getPrimeExponentQ(), c.getCrtCoefficient()));
        byte[] m1 = new byte[(c.getModulus().bitLength() + 7) / 8 - 32 - 3];
        new SecureRandom().nextBytes(m1);
        s.update(m1, 0, m1.length);
        s.update(challenge, 0, challenge.length);
        return s.generateSignature();
    }

    /** Dürüst bir çip. */
    static Verifier.Evidence genuine(KeyPair aa) throws Exception {
        Verifier.Evidence e = new Verifier.Evidence();
        e.documentNumber = "A00X00000";
        e.birthDate = "900101";
        e.expiryDate = "350101";
        e.dataGroups.put(1, dg1(mrz("TUR", e.documentNumber, e.birthDate, e.expiryDate)));
        e.dataGroups.put(2, tlv(0x75, new byte[]{1, 2, 3}));
        e.dataGroups.put(15, tlv(0x6F, aa.getPublic().getEncoded()));
        e.sod = sod(e.dataGroups, dsc, dscKey.getPrivate());
        e.aaChallenge = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
        if (aa.getPublic().getAlgorithm().equals("RSA")) e.aaResponse = signRsaAa(aa.getPrivate(), e.aaChallenge);
        else {
            Signature s = Signature.getInstance("SHA256withPLAIN-ECDSA", Crypto.PROVIDER);
            s.initSign(aa.getPrivate());
            s.update(e.aaChallenge);
            e.aaResponse = s.sign();
        }
        return e;
    }

    static void expect(Verdict v, String failingId, Verifier.Evidence e, TrustStore s) {
        Verifier.Result r = Verifier.verify(e, s, NOW);
        assertEquals(r.checks.toString(), v, r.verdict);
        if (failingId != null) assertTrue(r.checks.toString(), r.checks.stream()
                .anyMatch(c -> c.id.equals(failingId) && c.status != Check.Status.OK));
    }

    @Test public void genuineRsaAndEcPass() throws Exception {
        expect(Verdict.GERCEK, null, genuine(aaRsa), store(null));
        expect(Verdict.GERCEK, null, genuine(aaEc), store(null));
    }

    @Test public void alteredPersonalData() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.dataGroups.put(1, dg1(mrz("TUR", "A00X00000", "800101", "350101")));
        expect(Verdict.SAHTE, "butunluk", e, store(null));
    }

    @Test public void swappedPhoto() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.dataGroups.put(2, tlv(0x75, new byte[]{9, 9, 9}));
        expect(Verdict.SAHTE, "butunluk", e, store(null));
    }

    @Test public void selfMadeAuthorityIsNeverGenuine() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        X509Certificate fake = cert("C=TR,CN=Test DS", evilKey.getPublic(), "C=TR,CN=Test CSCA", evilKey.getPrivate(), false);
        e.sod = sod(e.dataGroups, fake, evilKey.getPrivate());
        expect(Verdict.DOGRULANAMADI, "zincir", e, store(null));
    }

    @Test public void signedWithWrongKey() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.sod = sod(e.dataGroups, dsc, evilKey.getPrivate());
        expect(Verdict.SAHTE, "sod", e, store(null));
    }

    @Test public void signerDetailsHaveNoPersonalData() throws Exception {
        String d = Verifier.verify(genuine(aaRsa), store(null), NOW).signerDetails;
        assertTrue(d, d.contains("Veren: CN=Test CSCA") && d.contains("imza uyuyor"));
        assertFalse(d, d.contains("ORNEK") || d.contains("A00X00000") || d.contains("900101"));
    }

    @Test public void userFilesAreAcceptedOnlyWhenPinned() throws Exception {
        TrustStore s = new TrustStore();
        Set<String> pin = Collections.singleton(TrustStore.sha256(csca));
        assertThrows(SecurityException.class,
                () -> s.importUserFile(csca.getEncoded(), TrustStore.TR_ROOTS, TrustStore.UN_CSCA, NOW));
        assertTrue(s.anchors.isEmpty());
        assertEquals(TrustStore.Kind.KOK, s.importUserFile(csca.getEncoded(), pin, TrustStore.UN_CSCA, NOW));
        assertEquals(TrustStore.Kind.CRL, s.importUserFile(crl(null), pin, TrustStore.UN_CSCA, NOW));
        expect(Verdict.GERCEK, null, genuine(aaRsa), s);
        for (String print : TrustStore.TR_ROOTS) assertTrue(print.matches("[0-9A-F]{64}"));
    }

    @Test public void emptyTrustStore() throws Exception {
        expect(Verdict.DOGRULANAMADI, "zincir", genuine(aaRsa), new TrustStore());
    }

    @Test public void revokedSigner() throws Exception {
        expect(Verdict.SAHTE, "iptal", genuine(aaRsa), store(dsc.getSerialNumber()));
    }

    @Test public void missingCrlIsOnlyPartial() throws Exception {
        TrustStore s = new TrustStore();
        s.load("csca.cer", csca.getEncoded());
        expect(Verdict.SINIRLI, "iptal", genuine(aaRsa), s);
    }

    @Test public void clonedChipWithoutPrivateKey() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.aaResponse = signRsaAa(evilKey.getPrivate(), e.aaChallenge);
        expect(Verdict.SAHTE, "klon", e, store(null));
    }

    @Test public void replayedAnswer() throws Exception {
        for (KeyPair k : new KeyPair[]{aaRsa, aaEc}) {
            Verifier.Evidence e = genuine(k);
            e.aaChallenge = new byte[]{8, 7, 6, 5, 4, 3, 2, 1};
            expect(Verdict.SAHTE, "klon", e, store(null));
        }
    }

    @Test public void hiddenCloneKey() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.dataGroups.remove(15);
        expect(Verdict.SAHTE, "klon", e, store(null));
    }

    @Test public void refusedChallenge() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.aaResponse = null;
        e.aaRefused = true;
        expect(Verdict.SAHTE, "klon", e, store(null));
    }

    @Test public void inputMismatchAndExpiry() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.documentNumber = "A00X00001";
        expect(Verdict.SAHTE, "mrz", e, store(null));

        e = genuine(aaRsa);
        e.expiryDate = "260101";
        e.dataGroups.put(1, dg1(mrz("TUR", e.documentNumber, e.birthDate, e.expiryDate)));
        e.sod = sod(e.dataGroups, dsc, dscKey.getPrivate());
        expect(Verdict.SAHTE, "tarih", e, store(null));
    }

    @Test public void otherCountrysKeyCannotSignTurkishId() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.dataGroups.put(1, dg1(mrz("FRA", e.documentNumber, e.birthDate, e.expiryDate)));
        e.sod = sod(e.dataGroups, dsc, dscKey.getPrivate());
        expect(Verdict.SAHTE, "ulke", e, store(null));
    }

    @Test public void noCloneProtectionIsOnlyPartial() throws Exception {
        Verifier.Evidence e = genuine(aaRsa);
        e.dataGroups.remove(15);
        e.sod = sod(e.dataGroups, dsc, dscKey.getPrivate());
        e.aaResponse = null;
        expect(Verdict.SINIRLI, "klon", e, store(null));
    }

    @Test public void garbageNeverCrashesOrPasses() throws Exception {
        Random rnd = new Random(1);
        Verifier.Evidence good = genuine(aaRsa);
        for (int i = 0; i < 300; i++) {
            Verifier.Evidence e = genuine(aaEc);
            e.sod = good.sod.clone();
            e.dataGroups.clear();
            e.dataGroups.putAll(good.dataGroups);
            e.aaChallenge = good.aaChallenge;
            e.aaResponse = good.aaResponse;
            int at = rnd.nextInt(e.sod.length);
            e.sod[at] ^= 1 << rnd.nextInt(8);
            Verifier.Result r = Verifier.verify(e, store(null), NOW);
            // İmzasız alanlardaki bit değişiklikleri zararsızdır; kabul edilirse veriler aynı kalmalı.
            if (r.verdict == Verdict.GERCEK) assertEquals("A00X00000", r.mrz.documentNumber);
        }
        Verifier.Evidence e = genuine(aaRsa);
        e.sod = new byte[]{0x77, (byte) 0x82, 0x7F};
        expect(Verdict.SAHTE, "sod", e, store(null));
    }

    @Test public void masterListAndLdifCrlLoad() throws Exception {
        byte[] content = new DERSequence(new ASN1Encodable[]{new ASN1Integer(0),
                new DERSet(new JcaX509CertificateHolder(csca).toASN1Structure())}).getEncoded("DER");
        CMSSignedDataGenerator g = new CMSSignedDataGenerator();
        g.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().setProvider(Crypto.PROVIDER).build())
                .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(Crypto.PROVIDER)
                        .build(dscKey.getPrivate()), dsc));
        g.addCertificate(new JcaX509CertificateHolder(dsc));
        byte[] ml = g.generate(new CMSProcessableByteArray(
                new ASN1ObjectIdentifier("2.23.136.1.1.2"), content), true).getEncoded();
        String b64 = java.util.Base64.getEncoder().encodeToString(crl(null));
        StringBuilder ldif = new StringBuilder("dn: cn=x\ncertificateRevocationList;binary:: " + b64.substring(0, 40) + "\n");
        for (int i = 40; i < b64.length(); i += 60)
            ldif.append(' ').append(b64, i, Math.min(i + 60, b64.length())).append('\n');
        TrustStore s = new TrustStore();
        s.load("icao.ml", ml);
        s.load("crl.ldif", ldif.toString().getBytes(StandardCharsets.UTF_8));
        assertEquals(1, s.anchors.size());
        assertEquals(1, s.crls.size());
        expect(Verdict.GERCEK, null, genuine(aaRsa), s);

        // Telefondan yükleme: imzacı yalnızca sabitlenmiş köke bağlanıyorsa kabul edilir.
        TrustStore pinned = new TrustStore();
        pinned.loadPinnedMasterList(ml, Collections.singleton(TrustStore.sha256(csca)), NOW);
        assertEquals(1, pinned.anchors.size());
        TrustStore rejected = new TrustStore();
        assertThrows(SecurityException.class, () -> rejected.loadPinnedMasterList(ml, TrustStore.UN_CSCA, NOW));
        assertTrue(rejected.anchors.isEmpty());

        byte[] other = g.generate(new CMSProcessableByteArray(
                new ASN1ObjectIdentifier("1.2.3.4"), content), true).getEncoded();
        assertThrows(SecurityException.class, () -> new TrustStore().load("saglik.ml", other));
    }

    @Test public void crlSignedAfterCountryKeyRollover() throws Exception {
        KeyPair next = rsa(3072);
        X509Certificate nextCsca = cert("C=TR,CN=Test CSCA", next.getPublic(), "C=TR,CN=Test CSCA", next.getPrivate(), true);
        for (BigInteger revoked : new BigInteger[]{null, dsc.getSerialNumber()}) {
            X509v2CRLBuilder b = new X509v2CRLBuilder(new X500Name("C=TR,CN=Test CSCA"), PAST);
            b.setNextUpdate(FUTURE);
            if (revoked != null) b.addCRLEntry(revoked, PAST, 0);
            TrustStore s = new TrustStore();
            s.load("old.cer", csca.getEncoded());
            s.load("new.cer", nextCsca.getEncoded());
            s.load("new.crl", b.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(Crypto.PROVIDER)
                    .build(next.getPrivate())).getEncoded());
            expect(revoked == null ? Verdict.GERCEK : Verdict.SAHTE, revoked == null ? null : "iptal", genuine(aaRsa), s);
        }
    }

    @Test public void mrzHelpers() {
        assertEquals("900101", Mrz.toMrzDate("01.01.1990"));
        assertThrows(IllegalArgumentException.class, () -> Mrz.toMrzDate("31.02.2030"));
        // ICAO 9303 örnek TD3 MRZ
        Mrz m = Mrz.parse("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10");
        assertTrue(m.checkDigitsValid);
        assertEquals("L898902C3", m.documentNumber);
    }
}
