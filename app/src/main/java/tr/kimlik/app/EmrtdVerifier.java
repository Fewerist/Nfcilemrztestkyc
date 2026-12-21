package tr.kimlik.app;

import android.nfc.tech.IsoDep;

import net.sf.scuba.smartcards.CardService;

import org.jmrtd.BACKey;
import org.jmrtd.PassportService;
import org.jmrtd.lds.SODFile;
import org.jmrtd.lds.icao.DG1File;
import org.jmrtd.lds.icao.DG2File;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import tr.kimlik.mrz.MrzData;
import tr.kimlik.mrz.MrzParser;
import tr.kimlik.verify.MrzNfcVerifier;

/**
 * NFC çipi okuma ve doğrulama akışı (ICAO 9303 eMRTD):
 *   1) BAC  : MRZ'den türetilen anahtarla çip açılır
 *   2) DG1  : çipteki MRZ kopyası kameradan okunan MRZ ile karşılaştırılır (ZORUNLU)
 *   3) DG2  : yüz verisi okunur
 *   4) PA-hash : SOD içindeki DG hash'leri gerçek DG verisiyle karşılaştırılır
 *   5) PA-imza : SOD imza zinciri (DSC -> CSCA). CSCA sertifikaları yoksa ATLANIR
 *   6) AA   : çip DG15 yayınlıyorsa challenge-response (bu sürümde ATLANIR, TODO)
 *
 * Sonuç: VERIFIED (hepsi geçti), PARTIAL (geçen adımlar var, bazıları atlandı), FAILED (en az biri başarısız).
 */
public final class EmrtdVerifier {

    public enum Status { VERIFIED, PARTIAL, FAILED }

    public static final class Step {
        public final String name;
        public final boolean ok;
        public final boolean skipped;
        public final String detail;

        Step(String name, boolean ok, boolean skipped, String detail) {
            this.name = name;
            this.ok = ok;
            this.skipped = skipped;
            this.detail = detail;
        }

        static Step pass(String name, String detail) { return new Step(name, true, false, detail); }
        static Step fail(String name, String detail) { return new Step(name, false, false, detail); }
        static Step skip(String name, String detail) { return new Step(name, false, true, detail); }
    }

    public static final class Report {
        public final List<Step> steps = new ArrayList<>();

        public Status status() {
            boolean anySkipped = false;
            for (Step s : steps) {
                if (s.skipped) anySkipped = true;
                else if (!s.ok) return Status.FAILED;
            }
            return anySkipped ? Status.PARTIAL : Status.VERIFIED;
        }
    }

    private EmrtdVerifier() {}

    public static Report run(IsoDep isoDep, String[] mrzLines) {
        Report report = new Report();

        MrzData mrz;
        try {
            if (mrzLines == null || mrzLines.length < 3 || mrzLines[0] == null || mrzLines[1] == null || mrzLines[2] == null) {
                report.steps.add(Step.fail("Kamera MRZ geçerliliği", "MRZ verisi alınamadı, taramayı tekrarlayın"));
                return report;
            }
            mrz = MrzParser.parse(mrzLines[0], mrzLines[1], mrzLines[2]);
        } catch (MrzParser.ParseException e) {
            report.steps.add(Step.fail("Kamera MRZ geçerliliği", e.getMessage()));
            return report;
        }

        PassportService ps = null;
        try {
            isoDep.setTimeout(10_000);
            CardService cardService = new IsoDepCardService(isoDep);
            cardService.open();
            ps = new PassportService(cardService, 256, 224, false, false);
            ps.open();
            ps.sendSelectApplet(false);

            // 1) BAC: çip, MRZ bilgisini bilen fiziksel karta ait olduğunu kanıtlar
            ps.doBAC(new BACKey(mrz.documentNumber, mrz.birthDate, mrz.expiryDate));
            report.steps.add(Step.pass("BAC (MRZ anahtarıyla çip açma)", "Çip MRZ anahtarını kabul etti"));

            // 2) DG1 <-> kamera MRZ çapraz doğrulaması
            // Hash'ler ham dosya baytları üzerinden alınır (yeniden kodlama hash'i bozar)
            byte[] dg1Bytes = readAll(ps.getInputStream(PassportService.EF_DG1));
            new DG1File(new ByteArrayInputStream(dg1Bytes)); // yapı kontrolü
            MrzNfcVerifier.Result cross = MrzNfcVerifier.verify(mrzLines, dg1Bytes, null);
            report.steps.add(cross.ok
                    ? Step.pass("MRZ <-> NFC DG1 çapraz doğrulama", "Kamera MRZ'si çipteki MRZ ile eşleşti")
                    : Step.fail("MRZ <-> NFC DG1 çapraz doğrulama", String.join("; ", cross.mismatches)));

            // 3) DG2 (yüz verisi)
            byte[] dg2Bytes = readAll(ps.getInputStream(PassportService.EF_DG2));
            new DG2File(new ByteArrayInputStream(dg2Bytes)); // yapı kontrolü
            report.steps.add(Step.pass("DG2 yüz verisi okundu", dg2Bytes.length + " bayt"));

            // 4) SOD: DG hash bütünlüğü
            SODFile sod = new SODFile(new ByteArrayInputStream(readAll(ps.getInputStream(PassportService.EF_SOD))));
            Map<Integer, byte[]> expected = sod.getDataGroupHashes();
            String digestAlg = sod.getDigestAlgorithm();
            boolean h1 = hashMatches(digestAlg, dg1Bytes, expected.get(1));
            boolean h2 = hashMatches(digestAlg, dg2Bytes, expected.get(2));
            report.steps.add((h1 && h2)
                    ? Step.pass("PA: DG hash bütünlüğü (SOD)", "DG1 ve DG2 hash'leri SOD ile eşleşti (" + digestAlg + ")")
                    : Step.fail("PA: DG hash bütünlüğü (SOD)", "DG1=" + h1 + ", DG2=" + h2));

            // 5) SOD imza zinciri: CSCA sertifikaları olmadan yapılamaz
            report.steps.add(Step.skip("PA: SOD imza zinciri (DSC -> CSCA)",
                    "CSCA sertifikaları yapılandırılmadı (assets/csca/ altına eklenmeli)"));

            // 6) Active Authentication
            if (expected.containsKey(15)) {
                report.steps.add(Step.skip("Active Authentication (DG15)",
                        "Çip AA destekliyor; bu sürümde challenge-response uygulanmadı (TODO)"));
            } else {
                report.steps.add(Step.skip("Active Authentication (DG15)", "Çip AA desteklemiyor"));
            }

        } catch (Throwable e) {
            // Error türleri (ör. NoClassDefFoundError, UnsatisfiedLinkError) da yakalanır; uygulama çökmez
            report.steps.add(Step.fail("NFC okuma", e.getClass().getSimpleName() + ": " + e.getMessage()));
        } finally {
            try { if (ps != null) ps.close(); } catch (Throwable ignored) { }
        }
        return report;
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try (InputStream is = in) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) != -1) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }

    private static boolean hashMatches(String algorithm, byte[] data, byte[] expected) throws Exception {
        if (expected == null || algorithm == null) return false;
        String normalized = algorithm.replace("-", "").toUpperCase();
        String javaAlg = normalized.equals("SHA256") ? "SHA-256"
                : normalized.equals("SHA1") ? "SHA-1"
                : algorithm;
        byte[] actual = MessageDigest.getInstance(javaAlg).digest(data);
        return MessageDigest.isEqual(actual, expected);
    }
}
