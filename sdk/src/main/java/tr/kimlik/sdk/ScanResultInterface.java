package tr.kimlik.sdk;

public interface ScanResultInterface {
    /** MRZ okunup doğrulandığında ana thread'de çağrılır. */
    void result(PassportModel passportModel);
}
