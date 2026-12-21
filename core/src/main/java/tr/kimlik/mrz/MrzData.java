package tr.kimlik.mrz;

/** TD1 (kimlik kartı, 3 x 30 karakter) MRZ'den çözümlenmiş alanlar. */
public final class MrzData {

    public final String documentCode;      // ör. "ID"
    public final String issuingState;      // ör. "TUR"
    public final String documentNumber;    // 9 karakter (kart seri no)
    public final String optionalData1;     // TC kimlik no bu alanda bulunur (kart üreticisine göre)
    public final String birthDate;         // YYMMDD
    public final String sex;               // M / F / <
    public final String expiryDate;        // YYMMDD
    public final String nationality;       // ör. "TUR"
    public final String optionalData2;
    public final String primaryName;       // soyad
    public final String secondaryName;     // ad(lar)

    public MrzData(String documentCode, String issuingState, String documentNumber,
                   String optionalData1, String birthDate, String sex, String expiryDate,
                   String nationality, String optionalData2,
                   String primaryName, String secondaryName) {
        this.documentCode = documentCode;
        this.issuingState = issuingState;
        this.documentNumber = documentNumber;
        this.optionalData1 = optionalData1;
        this.birthDate = birthDate;
        this.sex = sex;
        this.expiryDate = expiryDate;
        this.nationality = nationality;
        this.optionalData2 = optionalData2;
        this.primaryName = primaryName;
        this.secondaryName = secondaryName;
    }

    /** BAC/PACE anahtarı için MRZ bilgi dizgisi: belge no + KD, doğum + KD, son geçerlilik + KD. */
    public String documentNumberWithCheck() {
        return documentNumber + CheckDigit.compute(documentNumber);
    }
}
