package tr.kimlik.sdk.nfc;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.nfc.tech.IsoDep;

import com.gemalto.jp2.JP2Decoder;

import org.jmrtd.BACKey;
import org.jmrtd.PassportService;
import org.jmrtd.lds.CardAccessFile;
import org.jmrtd.lds.PACEInfo;
import org.jmrtd.lds.SODFile;
import org.jmrtd.lds.SecurityInfo;
import org.jmrtd.lds.icao.DG11File;
import org.jmrtd.lds.icao.DG12File;
import org.jmrtd.lds.icao.DG1File;
import org.jmrtd.lds.icao.DG2File;
import org.jmrtd.lds.iso19794.FaceImageInfo;
import org.jmrtd.lds.iso19794.FaceInfo;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import tr.kimlik.sdk.PassportModel;
import tr.kimlik.sdk.VerificationResult;
import tr.kimlik.verify.MrzNfcVerifier;

/** ICAO 9303 çip okuması: PACE/BAC, DG1, DG2, varsa DG11/DG12 ve SOD hash kontrolü. */
class ChipReader {

    interface Progress {
        void step(String file, String status);
    }

    private final IsoDep isoDep;
    private final PassportModel scanned;
    private final Progress progress;
    private PassportService service;

    ChipReader(IsoDep isoDep, PassportModel scanned, Progress progress) {
        this.isoDep = isoDep;
        this.scanned = scanned;
        this.progress = progress;
    }

    PassportModel read() throws Exception {
        isoDep.setTimeout(10_000);
        IsoDepCardService card = new IsoDepCardService(isoDep);
        card.open();
        try {
            service = new PassportService(card, PassportService.NORMAL_MAX_TRANCEIVE_LENGTH,
                    PassportService.DEFAULT_MAX_BLOCKSIZE, false, false);
            service.open();

            progress.step("BAC/PACE", "Start");
            String protocol = authenticate();
            progress.step("BAC/PACE", "Finish");

            PassportModel out = new PassportModel();
            VerificationResult check = new VerificationResult();
            out.setVerification(check);
            check.pass("Çip erişimi (" + protocol + ")", "Çip MRZ anahtarını kabul etti");

            byte[] sodBytes = file("SOD", PassportService.EF_SOD);
            SODFile sod = new SODFile(new ByteArrayInputStream(sodBytes));
            Map<Integer, byte[]> hashes = sod.getDataGroupHashes();
            String algorithm = sod.getDigestAlgorithm();

            byte[] dg1 = file("DG1", PassportService.EF_DG1);
            readDg1(dg1, out);
            MrzNfcVerifier.Result cross =
                    MrzNfcVerifier.verify(scanned.getMrz().split("\n"), dg1, null);
            if (cross.ok) check.pass("MRZ <-> çip (DG1)", "Kameradan okunan MRZ çiptekiyle eşleşti");
            else check.fail("MRZ <-> çip (DG1)", String.join("; ", cross.mismatches));
            checkHash(check, algorithm, 1, dg1, hashes);

            byte[] dg2 = file("DG2", PassportService.EF_DG2);
            checkHash(check, algorithm, 2, dg2, hashes);
            out.setBiometricImage(face(dg2));

            // İsteğe bağlı veri grupları yalnızca SOD'da listeleniyorsa okunur
            if (hashes.containsKey(11)) {
                try {
                    byte[] dg11 = file("DG11", PassportService.EF_DG11);
                    checkHash(check, algorithm, 11, dg11, hashes);
                    readDg11(dg11, out);
                } catch (Exception e) {
                    check.skip("DG11 ek kişisel veriler", e.getClass().getSimpleName());
                }
            }
            if (hashes.containsKey(12)) {
                try {
                    byte[] dg12 = file("DG12", PassportService.EF_DG12);
                    checkHash(check, algorithm, 12, dg12, hashes);
                    readDg12(dg12, out);
                } catch (Exception e) {
                    check.skip("DG12 belge verileri", e.getClass().getSimpleName());
                }
            }

            check.skip("SOD imza zinciri (CSCA)", "CSCA sertifikaları yapılandırılmadı");
            check.skip("Active Authentication", hashes.containsKey(15)
                    ? "Çip destekliyor, SDK henüz uygulamıyor" : "Çip desteklemiyor");
            return out;
        } finally {
            if (service != null) service.close();
            card.close();
        }
    }

    private String authenticate() throws Exception {
        BACKey key = new BACKey(scanned.getDocumentNumber(), scanned.getDateOfBirth(),
                scanned.getDateOfExpiry());
        boolean pace = false;
        try {
            CardAccessFile access = new CardAccessFile(
                    service.getInputStream(PassportService.EF_CARD_ACCESS));
            for (SecurityInfo info : access.getSecurityInfos()) {
                if (info instanceof PACEInfo) {
                    PACEInfo p = (PACEInfo) info;
                    service.doPACE(key, p.getObjectIdentifier(),
                            PACEInfo.toParameterSpec(p.getParameterId()), null);
                    pace = true;
                    break;
                }
            }
        } catch (Exception e) {
            pace = false; // PACE yoksa veya başarısızsa BAC denenir
        }
        service.sendSelectApplet(pace);
        if (!pace) service.doBAC(key);
        return pace ? "PACE" : "BAC";
    }

    private byte[] file(String name, short id) throws Exception {
        progress.step(name, "Start");
        try (InputStream in = service.getInputStream(id)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            progress.step(name, "Finish");
            return out.toByteArray();
        }
    }

    private static void checkHash(VerificationResult check, String algorithm, int group,
                                  byte[] data, Map<Integer, byte[]> hashes) throws Exception {
        String name = "DG" + group + " bütünlüğü (SOD)";
        byte[] expected = hashes.get(group);
        if (expected != null && Arrays.equals(MessageDigest.getInstance(algorithm).digest(data), expected)) {
            check.pass(name, algorithm);
        } else {
            check.fail(name, "Hash eşleşmedi");
        }
    }

    private static void readDg1(byte[] bytes, PassportModel out) throws IOException {
        org.jmrtd.lds.icao.MRZInfo info = new DG1File(new ByteArrayInputStream(bytes)).getMRZInfo();
        out.setDocumentCode(clean(info.getDocumentCode()));
        out.setIssuingState(clean(info.getIssuingState()));
        out.setDocumentNumber(clean(info.getDocumentNumber()));
        out.setNationality(clean(info.getNationality()));
        out.setDateOfBirth(info.getDateOfBirth());
        out.setDateOfExpiry(info.getDateOfExpiry());
        out.setGender(String.valueOf(info.getGender()));
        out.setPrimaryIdentifier(clean(info.getPrimaryIdentifier()));
        out.setSecondaryIdentifier(clean(info.getSecondaryIdentifier()));
        out.setLastName(out.getPrimaryIdentifier());
        out.setFirstName(out.getSecondaryIdentifier());
        out.setOptionalData1(clean(info.getOptionalData1()));
        out.setOptionalData2(clean(info.getOptionalData2()));
        out.setPersonalNumber(clean(info.getPersonalNumber()));
        out.setMrz(info.toString());
    }

    private static void readDg11(byte[] bytes, PassportModel out) throws IOException {
        DG11File dg = new DG11File(new ByteArrayInputStream(bytes));
        out.setNameOfHolder(clean(dg.getNameOfHolder()));
        out.setOtherNames(dg.getOtherNames());
        if (dg.getPersonalNumber() != null) out.setPersonalNumber(clean(dg.getPersonalNumber()));
        out.setFullDateOfBirth(dg.getFullDateOfBirth());
        out.setPlaceOfBirth(dg.getPlaceOfBirth());
        out.setPermanentAddress(dg.getPermanentAddress());
        out.setTelephone(dg.getTelephone());
        out.setProfession(dg.getProfession());
    }

    private static void readDg12(byte[] bytes, PassportModel out) throws IOException {
        DG12File dg = new DG12File(new ByteArrayInputStream(bytes));
        out.setIssuingAuthority(clean(dg.getIssuingAuthority()));
        out.setDateOfIssue(dg.getDateOfIssue());
        List<String> others = dg.getNamesOfOtherPersons();
        out.setNamesOfOtherPersons(others);
    }

    private static Bitmap face(byte[] dg2) throws IOException {
        for (FaceInfo faceInfo : new DG2File(new ByteArrayInputStream(dg2)).getFaceInfos()) {
            for (FaceImageInfo image : faceInfo.getFaceImageInfos()) {
                byte[] data = new byte[image.getImageLength()];
                new DataInputStream(image.getImageInputStream()).readFully(data);
                String mime = String.valueOf(image.getMimeType()).toLowerCase(java.util.Locale.ROOT);
                if (mime.contains("jp2") || mime.contains("jpeg2000")) {
                    return new JP2Decoder(data).decode();
                }
                return BitmapFactory.decodeByteArray(data, 0, data.length);
            }
        }
        return null;
    }

    private static String clean(String s) {
        return s == null ? null : s.replace('<', ' ').trim();
    }
}
