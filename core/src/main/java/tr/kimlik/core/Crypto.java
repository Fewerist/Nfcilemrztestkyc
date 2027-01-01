package tr.kimlik.core;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;

public final class Crypto {
    /** Android'in kırpılmış "BC" sağlayıcısı yerine nesne olarak verilen tam sürüm. */
    public static final Provider PROVIDER = new BouncyCastleProvider();
    private Crypto() {}
}
