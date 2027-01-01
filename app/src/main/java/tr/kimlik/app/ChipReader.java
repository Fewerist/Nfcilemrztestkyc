package tr.kimlik.app;

import android.nfc.TagLostException;
import android.nfc.tech.IsoDep;

import net.sf.scuba.smartcards.CardService;
import net.sf.scuba.smartcards.CardServiceException;

import org.jmrtd.BACKey;
import org.jmrtd.PACEKeySpec;
import org.jmrtd.PassportService;
import org.jmrtd.lds.CardAccessFile;
import org.jmrtd.lds.ChipAuthenticationPublicKeyInfo;
import org.jmrtd.lds.ChipAuthenticationInfo;
import org.jmrtd.lds.PACEInfo;
import org.jmrtd.lds.SecurityInfo;
import org.jmrtd.lds.icao.DG14File;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.SecureRandom;

import tr.kimlik.core.ActiveAuth;
import tr.kimlik.core.PassiveAuth;
import tr.kimlik.core.Verifier;

/** Çiple konuşur ve ham kanıtları toplar. Güven kararı vermez (o iş core modülünde). */
final class ChipReader {

    interface Progress { void step(String title, String explanation); }

    /** Kullanıcıya gösterilecek, sahtelik anlamına gelmeyen okuma hatası. */
    static final class ReadException extends Exception {
        ReadException(String message, Throwable cause) { super(message, cause); }
    }

    private static final int MAX_FILE = 512 * 1024;
    private static final String LOST = "Bağlantı koptu. Kartı telefonun arkasına düz koyun, kıpırdatmadan tekrar okutun.";

    static Verifier.Evidence read(IsoDep isoDep, String number, String birth, String expiry, Progress progress)
            throws ReadException {
        Verifier.Evidence ev = new Verifier.Evidence();
        ev.documentNumber = number;
        ev.birthDate = birth;
        ev.expiryDate = expiry;
        PassportService service = null;
        try {
            isoDep.setTimeout(10000);
            CardService card = CardService.getInstance(isoDep);
            card.open();
            service = new PassportService(card, PassportService.NORMAL_MAX_TRANCEIVE_LENGTH,
                    PassportService.DEFAULT_MAX_BLOCKSIZE, false, true);
            service.open();

            progress.step("Güvenli bağlantı kuruluyor",
                    "Girdiğiniz bilgiler çipin kilidini açan anahtara dönüştürülüyor.");
            openChannel(service, ev, new BACKey(number, birth, expiry), progress);

            progress.step("İmza dosyası okunuyor", "Devletin imzaladığı veri özetleri (EF.SOD) alınıyor.");
            ev.sod = readFile(service, PassportService.EF_SOD);
            PassiveAuth.Sod sod;
            try {
                sod = PassiveAuth.verifySignature(ev.sod);
            } catch (Exception invalid) {
                return ev; // çekirdek bunu "sahte" olarak raporlar
            }

            byte[] caProof = null;
            if (sod.lists(14)) {
                progress.step("Kopya çip kontrolü (1)", "Çipten gizli anahtarını kanıtlaması isteniyor.");
                byte[] dg14 = tryRead(service, 14);
                if (dg14 != null) {
                    ev.dataGroups.put(14, dg14);
                    caProof = chipAuthentication(service, ev, dg14);
                }
            }

            for (int dg : sod.hashes.keySet()) {
                if (dg == 3 || dg == 4 || dg == 14) continue; // parmak izi/iris yetki ister
                progress.step("Veriler okunuyor: DG" + dg + " " + name(dg), "Kartı kıpırdatmayın.");
                byte[] data = (dg == 1 && caProof != null) ? caProof : tryRead(service, dg);
                if (data != null) ev.dataGroups.put(dg, data);
            }

            byte[] dg15 = ev.dataGroups.get(15);
            if (dg15 != null) {
                progress.step("Kopya çip kontrolü (2)", "Çipe rastgele bir soru gönderiliyor; imzalaması gerekiyor.");
                activeAuthentication(service, ev, dg15);
            }
            return ev;
        } catch (ReadException e) {
            throw e;
        } catch (Exception e) {
            throw new ReadException(isLost(e) ? LOST : "Çip okunamadı: " + e.getMessage(), e);
        } finally {
            if (service != null) service.close();
        }
    }

    private static void openChannel(PassportService service, Verifier.Evidence ev, BACKey key, Progress progress)
            throws Exception {
        PACEInfo pace = null;
        try {
            ev.cardAccess = readFile(service, PassportService.EF_CARD_ACCESS);
            for (SecurityInfo info : new CardAccessFile(new ByteArrayInputStream(ev.cardAccess)).getSecurityInfos()) {
                if (info instanceof PACEInfo) { pace = (PACEInfo) info; break; }
            }
        } catch (Exception e) {
            if (isLost(e)) throw e;
            // EF.CardAccess yok: eski belge. DG14 PACE diyorsa çekirdek bunu yakalar.
        }
        try {
            if (pace != null) {
                service.doPACE(PACEKeySpec.createMRZKey(key), pace.getObjectIdentifier(),
                        PACEInfo.toParameterSpec(pace.getParameterId()), pace.getParameterId());
                service.sendSelectApplet(true);
            } else {
                progress.step("Eski tip güvenli bağlantı (BAC)", "Bu çip PACE sunmuyor.");
                service.sendSelectApplet(false);
                service.doBAC(key);
            }
        } catch (Exception e) {
            if (isLost(e)) throw e;
            // PACE sunan çipte bilerek BAC'a düşülmez.
            throw new ReadException("Çip kilidi açılamadı. Seri no, doğum tarihi ve geçerlilik tarihini "
                    + "karttakiyle karşılaştırın. Bilgiler kesin doğruysa bu belgeye güvenmeyin.", e);
        }
    }

    /** Başarılıysa yeni şifreli kanaldan okunan DG1'i döndürür; kanıt bu okumadır. */
    private static byte[] chipAuthentication(PassportService service, Verifier.Evidence ev, byte[] dg14)
            throws Exception {
        ChipAuthenticationPublicKeyInfo publicKey = null;
        ChipAuthenticationInfo info = null;
        try {
            DG14File file = new DG14File(new ByteArrayInputStream(dg14));
            for (SecurityInfo s : file.getSecurityInfos()) {
                if (publicKey == null && s instanceof ChipAuthenticationPublicKeyInfo)
                    publicKey = (ChipAuthenticationPublicKeyInfo) s;
            }
            if (publicKey == null) return null;
            for (SecurityInfo s : file.getSecurityInfos()) {
                if (s instanceof ChipAuthenticationInfo) {
                    ChipAuthenticationInfo c = (ChipAuthenticationInfo) s;
                    if (c.getKeyId() == null ? publicKey.getKeyId() == null : c.getKeyId().equals(publicKey.getKeyId()))
                        info = c;
                }
            }
            service.doEACCA(publicKey.getKeyId(), info == null ? null : info.getObjectIdentifier(),
                    publicKey.getObjectIdentifier(), publicKey.getSubjectPublicKey());
            byte[] dg1 = readFile(service, fid(1));
            ev.chipAuth = Verifier.ChipAuth.PASSED;
            return dg1;
        } catch (Exception e) {
            if (isLost(e)) throw e;
            ev.chipAuth = Verifier.ChipAuth.FAILED;
            return null;
        }
    }

    private static void activeAuthentication(PassportService service, Verifier.Evidence ev, byte[] dg15)
            throws Exception {
        byte[] challenge = new byte[8];
        new SecureRandom().nextBytes(challenge);
        ev.aaChallenge = challenge;
        try {
            java.security.PublicKey key = ActiveAuth.publicKey(dg15);
            boolean rsa = key instanceof java.security.interfaces.RSAPublicKey;
            ev.aaResponse = service.doAA(key, rsa ? "SHA-1" : "SHA-256",
                    rsa ? "SHA1WithRSA/ISO9796-2" : "SHA256withECDSA", challenge).getResponse();
        } catch (Exception e) {
            if (isLost(e)) throw e;
            ev.aaRefused = true;
        }
    }

    private static short fid(int dg) { return (short) (0x0100 + dg); }

    /** Bağlantı kopması hata verir; çipin dosyayı vermemesi null döndürür. */
    private static byte[] tryRead(PassportService service, int dg) throws Exception {
        try {
            return readFile(service, fid(dg));
        } catch (Exception e) {
            if (isLost(e)) throw e;
            return null;
        }
    }

    private static byte[] readFile(PassportService service, short fid) throws CardServiceException, IOException {
        try (InputStream in = service.getInputStream(fid, PassportService.DEFAULT_MAX_BLOCKSIZE)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[2048];
            for (int n; (n = in.read(buffer)) != -1; ) {
                out.write(buffer, 0, n);
                if (out.size() > MAX_FILE) throw new IOException("Dosya beklenenden büyük");
            }
            return out.toByteArray();
        }
    }

    private static boolean isLost(Throwable e) {
        for (int i = 0; e != null && i < 10; i++, e = e.getCause()) {
            if (e instanceof TagLostException) return true;
            String m = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
            if (m.contains("tag was lost") || m.contains("transceive failed") || m.contains("out of date")) return true;
        }
        return false;
    }

    private static String name(int dg) {
        switch (dg) {
            case 1: return "(kimlik bilgileri)";
            case 2: return "(fotoğraf)";
            case 15: return "(kopya kontrol anahtarı)";
            default: return "";
        }
    }
}
