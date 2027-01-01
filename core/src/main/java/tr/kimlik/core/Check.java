package tr.kimlik.core;

/** Tek bir kontrolün sonucu: ne bakıldı, ne çıktı, kullanıcıya ne anlama geliyor. */
public final class Check {
    public enum Status { OK, WARN, FAIL, UNKNOWN }

    public final String id;
    public final Status status;
    public final String title;
    public final String message;

    public Check(String id, Status status, String title, String message) {
        this.id = id;
        this.status = status;
        this.title = title;
        this.message = message;
    }

    @Override public String toString() { return status + " [" + id + "] " + title + ": " + message; }
}
