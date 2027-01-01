package tr.kimlik.core;

import java.util.List;

/** En kötü bulgu kazanır. Kanıt eksikse asla GERCEK denmez. */
public enum Verdict {
    GERCEK("DOĞRULANDI", "Çip imzalı, verileri değiştirilmemiş ve kopya kontrolünü geçti. Yine de fotoğrafı karşınızdaki kişiyle karşılaştırın."),
    SINIRLI("DİKKAT: KISMEN DOĞRULANDI", "Sahtelik bulgusu yok ama bazı güvenceler eksik. Tek başına güvenmeyin; sarı satırları okuyun."),
    DOGRULANAMADI("DOĞRULANAMADI", "Gerçek olduğu kanıtlanamadı. Bu belgeyi kabul etmeyin."),
    SAHTE("REDDEDİLDİ", "En az bir kontrol başarısız: belge sahte, kurcalanmış veya geçersiz olabilir. Kabul etmeyin; nedenini kırmızı satırlardan okuyun.");

    public final String title;
    public final String advice;

    Verdict(String title, String advice) { this.title = title; this.advice = advice; }

    /** Yeşil sonuç için bu kontrollerin her biri mevcut ve OK olmalı. */
    private static final String[] REQUIRED = {"sod", "zincir", "ulke", "iptal", "butunluk", "klon", "mrz", "tarih"};

    public static Verdict of(List<Check> checks) {
        boolean unknown = false, warn = false;
        for (Check c : checks) {
            if (c.status == Check.Status.FAIL) return SAHTE;
            if (c.status == Check.Status.UNKNOWN) unknown = true;
            if (c.status == Check.Status.WARN) warn = true;
        }
        if (unknown) return DOGRULANAMADI;
        for (String id : REQUIRED) {
            boolean ok = false;
            for (Check c : checks) if (c.id.equals(id)) { ok = true; break; }
            if (!ok) return DOGRULANAMADI;
        }
        return warn ? SINIRLI : GERCEK;
    }
}
