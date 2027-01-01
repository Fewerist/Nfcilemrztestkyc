package tr.kimlik.core;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA224Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.signers.ISO9796d2Signer;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;

/** Aktif Kimlik Doğrulama: çip, DG15'teki açık anahtarın gizli eşine sahip olduğunu kanıtlar. */
public final class ActiveAuth {

    public static PublicKey publicKey(byte[] dg15) throws Exception {
        Tlv t = Tlv.parse(dg15);
        if (t.tag != 0x6F) throw new SecurityException("DG15 etiketi hatalı");
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(t.value);
        String alg = spki.getAlgorithm().getAlgorithm().getId().equals("1.2.840.10045.2.1") ? "EC" : "RSA";
        return KeyFactory.getInstance(alg, Crypto.PROVIDER).generatePublic(new X509EncodedKeySpec(t.value));
    }

    /**
     * @param challenge bu okuma için rastgele üretilmiş 8 bayt
     * @param dg14      ECDSA kullanan çiplerde özet algoritmasını belirtir (yoksa null)
     */
    public static boolean verify(byte[] dg15, byte[] dg14, byte[] challenge, byte[] response) {
        if (challenge == null || challenge.length != 8 || response == null || response.length == 0) return false;
        try {
            PublicKey key = publicKey(dg15);
            if (key instanceof RSAPublicKey) return verifyRsa((RSAPublicKey) key, challenge, response);
            String alg = ecdsaAlgorithm(dg14);
            String[] tryThese = alg != null ? new String[]{alg}
                    : new String[]{"SHA256", "SHA384", "SHA512", "SHA224", "SHA1"};
            for (String h : tryThese) {
                Signature s = Signature.getInstance(h + "withPLAIN-ECDSA", Crypto.PROVIDER);
                s.initVerify(key);
                s.update(challenge);
                try {
                    if (s.verify(response)) return true;
                } catch (java.security.SignatureException e) {
                    return false;
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /** ISO 9796-2 şema 1. Özet algoritması imzanın sonundaki belirteçten anlaşılır. */
    private static boolean verifyRsa(RSAPublicKey key, byte[] challenge, byte[] response) throws Exception {
        RSAKeyParameters params = new RSAKeyParameters(false, key.getModulus(), key.getPublicExponent());
        byte[] plain = new RSAEngine() {{ init(false, params); }}.processBlock(response, 0, response.length);
        if (plain.length == 0) return false;
        if ((plain[plain.length - 1] & 0x0F) != 0x0C) // ISO 9796-2: temsilci 'C' ile bitmiyorsa n - s
            plain = key.getModulus().subtract(new BigInteger(1, plain)).toByteArray();
        int last = plain[plain.length - 1] & 0xFF;
        Digest digest;
        boolean implicit = last == 0xBC;
        if (implicit) digest = new SHA1Digest();
        else {
            if (last != 0xCC || plain.length < 2) return false;
            switch (plain[plain.length - 2] & 0xFF) {
                case 0x33: digest = new SHA1Digest(); break;
                case 0x34: digest = new SHA256Digest(); break;
                case 0x35: digest = new SHA512Digest(); break;
                case 0x36: digest = new SHA384Digest(); break;
                case 0x38: digest = new SHA224Digest(); break;
                default: return false;
            }
        }
        ISO9796d2Signer signer = new ISO9796d2Signer(new RSAEngine(), digest, implicit);
        signer.init(false, params);
        signer.updateWithRecoveredMessage(response);
        signer.update(challenge, 0, challenge.length);
        return signer.verifySignature(response);
    }

    private static String ecdsaAlgorithm(byte[] dg14) {
        if (dg14 == null) return null;
        for (ASN1Sequence info : SecurityInfos.parse(dg14)) {
            String oid = ((ASN1ObjectIdentifier) info.getObjectAt(0)).getId();
            if (!oid.equals("2.23.136.1.1.5")) continue; // ActiveAuthenticationInfo
            String a = ((ASN1ObjectIdentifier) info.getObjectAt(2)).getId();
            String p = "0.4.0.127.0.7.1.1.4.1.";
            if (a.startsWith(p)) {
                String[] names = {"SHA1", "SHA224", "SHA256", "SHA384", "SHA512"};
                int i = Integer.parseInt(a.substring(p.length())) - 1;
                if (i >= 0 && i < names.length) return names[i];
            }
        }
        return null;
    }
}
