package tr.kimlik.sdk;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** MRZ taraması ve çip okumasından gelen belge verisi. Bulunmayan alanlar null kalır. */
public class PassportModel {

    private android.graphics.Bitmap passportImage;
    private android.graphics.Bitmap biometricImage;
    private String optionalData1;
    private String optionalData2;
    private String firstName;
    private String lastName;
    private String documentCode;
    private String issuingState;
    private String primaryIdentifier;
    private String secondaryIdentifier;
    private String nationality;
    private String documentNumber;
    private String dateOfBirth;
    private String fullDateOfBirth;
    private String gender;
    private String dateOfExpiry;
    private String dateOfIssue;
    private String issuingAuthority;
    private List<String> namesOfOtherPersons;
    private List<String> otherNames;
    private String nameOfHolder;
    private String personalNumber;
    private List<String> placeOfBirth;
    private List<String> permanentAddress;
    private String telephone;
    private String profession;
    private String mrz;
    private String versionLDS;
    private VerificationResult verification;

    public android.graphics.Bitmap getPassportImage() { return passportImage; }
    public void setPassportImage(android.graphics.Bitmap passportImage) { this.passportImage = passportImage; }

    public android.graphics.Bitmap getBiometricImage() { return biometricImage; }
    public void setBiometricImage(android.graphics.Bitmap biometricImage) { this.biometricImage = biometricImage; }

    public String getOptionalData1() { return optionalData1; }
    public void setOptionalData1(String optionalData1) { this.optionalData1 = optionalData1; }

    public String getOptionalData2() { return optionalData2; }
    public void setOptionalData2(String optionalData2) { this.optionalData2 = optionalData2; }

    public String getFirstName() { return firstName; }
    public void setFirstName(String firstName) { this.firstName = firstName; }

    public String getLastName() { return lastName; }
    public void setLastName(String lastName) { this.lastName = lastName; }

    public String getDocumentCode() { return documentCode; }
    public void setDocumentCode(String documentCode) { this.documentCode = documentCode; }

    public String getIssuingState() { return issuingState; }
    public void setIssuingState(String issuingState) { this.issuingState = issuingState; }

    public String getPrimaryIdentifier() { return primaryIdentifier; }
    public void setPrimaryIdentifier(String primaryIdentifier) { this.primaryIdentifier = primaryIdentifier; }

    public String getSecondaryIdentifier() { return secondaryIdentifier; }
    public void setSecondaryIdentifier(String secondaryIdentifier) { this.secondaryIdentifier = secondaryIdentifier; }

    public String getNationality() { return nationality; }
    public void setNationality(String nationality) { this.nationality = nationality; }

    public String getDocumentNumber() { return documentNumber; }
    public void setDocumentNumber(String documentNumber) { this.documentNumber = documentNumber; }

    public String getDateOfBirth() { return dateOfBirth; }
    public void setDateOfBirth(String dateOfBirth) { this.dateOfBirth = dateOfBirth; }

    public String getFullDateOfBirth() { return fullDateOfBirth; }
    public void setFullDateOfBirth(String fullDateOfBirth) { this.fullDateOfBirth = fullDateOfBirth; }

    public String getGender() { return gender; }
    public void setGender(String gender) { this.gender = gender; }

    public String getDateOfExpiry() { return dateOfExpiry; }
    public void setDateOfExpiry(String dateOfExpiry) { this.dateOfExpiry = dateOfExpiry; }

    public String getDateOfIssue() { return dateOfIssue; }
    public void setDateOfIssue(String dateOfIssue) { this.dateOfIssue = dateOfIssue; }

    public String getIssuingAuthority() { return issuingAuthority; }
    public void setIssuingAuthority(String issuingAuthority) { this.issuingAuthority = issuingAuthority; }

    public List<String> getNamesOfOtherPersons() { return namesOfOtherPersons; }
    public void setNamesOfOtherPersons(List<String> namesOfOtherPersons) { this.namesOfOtherPersons = namesOfOtherPersons; }

    public List<String> getOtherNames() { return otherNames; }
    public void setOtherNames(List<String> otherNames) { this.otherNames = otherNames; }

    public String getNameOfHolder() { return nameOfHolder; }
    public void setNameOfHolder(String nameOfHolder) { this.nameOfHolder = nameOfHolder; }

    public String getPersonalNumber() { return personalNumber; }
    public void setPersonalNumber(String personalNumber) { this.personalNumber = personalNumber; }

    public List<String> getPlaceOfBirth() { return placeOfBirth; }
    public void setPlaceOfBirth(List<String> placeOfBirth) { this.placeOfBirth = placeOfBirth; }

    public List<String> getPermanentAddress() { return permanentAddress; }
    public void setPermanentAddress(List<String> permanentAddress) { this.permanentAddress = permanentAddress; }

    public String getTelephone() { return telephone; }
    public void setTelephone(String telephone) { this.telephone = telephone; }

    public String getProfession() { return profession; }
    public void setProfession(String profession) { this.profession = profession; }

    public String getMrz() { return mrz; }
    public void setMrz(String mrz) { this.mrz = mrz; }

    public String getVersionLDS() { return versionLDS; }
    public void setVersionLDS(String versionLDS) { this.versionLDS = versionLDS; }

    public VerificationResult getVerification() { return verification; }
    public void setVerification(VerificationResult verification) { this.verification = verification; }

    /** YYMMDD biçimindeki MRZ tarihini istenen biçime çevirir. */
    public String changeDateFormat(String dateValue, String newFormat) throws ParseException {
        Date date = new SimpleDateFormat("yyMMdd", Locale.US).parse(dateValue);
        return new SimpleDateFormat(newFormat, Locale.getDefault()).format(date);
    }

    /** Kişisel veri loglara düşmesin diye yalnızca belge türünü yazar. */
    @Override
    public String toString() { return "PassportModel{documentCode=" + documentCode + "}"; }
}
