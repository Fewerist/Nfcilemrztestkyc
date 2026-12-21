package tr.kimlik.sdk.nfc;

import tr.kimlik.sdk.PassportModel;

/** Çağrıların tümü ana thread'de yapılır. */
public interface NfcInterface {
    /** Okuma bitti. Güvenmeden önce nfcData.getVerification() durumuna bakın. */
    void result(PassportModel nfcData);

    /** Okuma aşaması. status "Start" veya "Finish" olur. */
    void steps(String file, String status);

    void error(Exception ex, String message);
}
