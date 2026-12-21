package tr.kimlik.sdk;

/** Taranacak belge türü. */
public enum CardType {
    /** Pasaport: 2 satır x 44 karakter MRZ (TD3). */
    Passport,
    /** Kimlik kartı: 3 satır x 30 karakter MRZ (TD1). */
    IdCard;

    /** MRZ'nin ilk karakterinden belge türünü verir. */
    public static CardType getType(char cardType) {
        return cardType == 'P' ? Passport : IdCard;
    }
}
