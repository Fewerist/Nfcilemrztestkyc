package tr.kimlik.app;

import android.app.Activity;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.Typeface;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.os.Bundle;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.gemalto.jp2.JP2Decoder;

import org.jmrtd.lds.icao.DG2File;
import org.jmrtd.lds.iso19794.FaceImageInfo;
import org.jmrtd.lds.iso19794.FaceInfo;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.util.Date;
import java.util.Locale;

import tr.kimlik.core.Check;
import tr.kimlik.core.Crypto;
import tr.kimlik.core.Mrz;
import tr.kimlik.core.TrustStore;
import tr.kimlik.core.Verdict;
import tr.kimlik.core.Verifier;

public final class MainActivity extends Activity implements NfcAdapter.ReaderCallback {

    private static final int GREEN = 0xFF1B7F3B, YELLOW = 0xFF9A6700, RED = 0xFFB3261E, GREY = 0xFF555555;

    private NfcAdapter nfc;
    private final TrustStore trust = new TrustStore();
    private String trustProblem;
    private EditText numberInput, birthInput, expiryInput;
    private LinearLayout log;
    private TextView activeStep;
    private volatile String[] armed; // {seri no, doğum, geçerlilik}; null ise okuma yapılmaz
    private volatile boolean busy;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        // Ekran görüntüsü ve son uygulamalar önizlemesi kimlik verisi sızdırmasın.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        java.security.Security.removeProvider("BC");
        java.security.Security.insertProviderAt(Crypto.PROVIDER, 1);
        nfc = NfcAdapter.getDefaultAdapter(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        root.setPadding(pad, pad, pad, pad);

        root.addView(text("Kimlik Doğrula", 24, Color.BLACK, true));
        numberInput = input(root, "Seri no (örn. A00X00000)",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        numberInput.setFilters(new InputFilter[]{new InputFilter.AllCaps(), new InputFilter.LengthFilter(14)});
        birthInput = input(root, "Doğum tarihi (GG.AA.YYYY)", InputType.TYPE_CLASS_DATETIME);
        expiryInput = input(root, "Son geçerlilik tarihi (GG.AA.YYYY)", InputType.TYPE_CLASS_DATETIME);

        Button start = new Button(this);
        start.setText("Kartı okut");
        start.setOnClickListener(v -> arm());
        root.addView(start);

        Button load = new Button(this);
        load.setText("Sertifika / liste yükle");
        load.setOnClickListener(v -> pick());
        root.addView(load);
        trustInfo = text("", 13, GREY, false);
        root.addView(trustInfo);

        log = new LinearLayout(this);
        log.setOrientation(LinearLayout.VERTICAL);
        root.addView(log);

        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        scroll.addView(root);
        setContentView(scroll);

        reloadTrust();
    }

    private static final int PICK = 1;
    private static final int MAX_LIST = 80 * 1024 * 1024;
    private TextView trustInfo;

    private void pick() {
        if (busy) return;
        android.content.Intent i = new android.content.Intent(android.content.Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(android.content.Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, PICK);
    }

    @Override protected void onActivityResult(int request, int code, android.content.Intent data) {
        if (request != PICK || code != RESULT_OK || data == null || data.getData() == null) return;
        armed = null;
        log.removeAllViews();
        activeStep = null;
        busy = true;
        add("Liste doğrulanıyor...", 16, Color.BLACK, true);
        android.net.Uri uri = data.getData();
        new Thread(() -> {
            String message;
            int color = GREEN;
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                byte[] bytes = readAll(in, MAX_LIST);
                TrustStore check = new TrustStore();
                TrustStore.Kind kind = check.importUserFile(bytes, TrustStore.TR_ROOTS, TrustStore.UN_CSCA, new Date());
                String name = kind == TrustStore.Kind.MASTER_LIST ? "list.ml"
                        : (kind == TrustStore.Kind.KOK ? "kok-" : "crl-") + java.util.Arrays.hashCode(bytes);
                java.io.File dir = new java.io.File(getFilesDir(), "trust");
                dir.mkdirs();
                try (java.io.FileOutputStream out = new java.io.FileOutputStream(new java.io.File(dir, name))) {
                    out.write(bytes);
                }
                message = kind == TrustStore.Kind.MASTER_LIST ? "ICAO listesi doğrulandı ve kaydedildi."
                        : kind == TrustStore.Kind.KOK ? "Resmi T.C. kök sertifikası doğrulandı ve kaydedildi."
                        : "İptal listesi kaydedildi.";
            } catch (Throwable e) {
                message = "Yüklenmedi: " + e.getMessage();
                color = RED;
            }
            String m = message;
            int c = color;
            ui(() -> {
                reloadTrust();
                add(m, 16, c, true);
                busy = false;
            });
        }).start();
    }

    private void reloadTrust() {
        loadTrust();
        trustInfo.setText("Yüklü: " + trust.anchors.size() + " ülke sertifikası, " + trust.crls.size()
                + " iptal listesi" + (trustProblem == null ? "" : "\n" + trustProblem));
        trustInfo.setTextColor(trustProblem == null ? GREY : RED);
    }

    private static byte[] readAll(InputStream in, int max) throws java.io.IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[65536];
        for (int n; (n = in.read(b)) != -1; ) {
            out.write(b, 0, n);
            if (out.size() > max) throw new java.io.IOException("Dosya çok büyük");
        }
        return out.toByteArray();
    }

    private void loadTrust() {
        trust.anchors.clear();
        trust.crls.clear();
        trustProblem = null;
        try {
            for (String file : getAssets().list("trust")) {
                if (!file.toLowerCase(Locale.ROOT).matches(".*\\.(cer|crt|der|pem|crl|ml|ldif)")) continue;
                try (InputStream in = getAssets().open("trust/" + file)) {
                    trust.load(file, readAll(in, MAX_LIST));
                }
            }
            java.io.File[] saved = new java.io.File(getFilesDir(), "trust").listFiles();
            if (saved != null) for (java.io.File file : saved) {
                try (InputStream in = new java.io.FileInputStream(file)) {
                    // Kayıtlı dosyalar her açılışta yeniden denetlenir.
                    trust.importUserFile(readAll(in, MAX_LIST), TrustStore.TR_ROOTS, TrustStore.UN_CSCA, new Date());
                }
            }
            if (trust.anchors.isEmpty()) trustProblem = "UYARI: Hiç ülke sertifikası yok. Önce ICAO listesini "
                    + "yükleyin; aksi halde hiçbir belge DOĞRULANDI sonucu alamaz.";
        } catch (Exception e) {
            trust.anchors.clear();
            trust.crls.clear();
            trustProblem = "Güven sertifikaları yüklenemedi: " + e.getMessage();
        }
    }

    private void arm() {
        if (busy) return;
        armed = null;
        log.removeAllViews();
        activeStep = null;
        if (nfc == null) { add("Bu telefonda NFC yok.", 16, RED, true); return; }
        if (!nfc.isEnabled()) { add("NFC kapalı. Telefon ayarlarından açıp tekrar deneyin.", 16, RED, true); return; }
        try {
            String number = numberInput.getText().toString().replaceAll("\\s", "").toUpperCase(Locale.ROOT);
            if (!number.matches("[A-Z0-9]{5,14}"))
                throw new IllegalArgumentException("Seri no yalnızca harf ve rakamdan oluşmalı");
            armed = new String[]{number, Mrz.toMrzDate(birthInput.getText().toString()),
                    Mrz.toMrzDate(expiryInput.getText().toString())};
        } catch (IllegalArgumentException e) {
            add("Giriş hatası: " + e.getMessage(), 16, RED, true);
            return;
        }
        ((InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE))
                .hideSoftInputFromWindow(log.getWindowToken(), 0);
        add("Kartı telefonun arkasına dayayın ve sonuç çıkana kadar kıpırdatmayın.", 17, Color.BLACK, true);
    }

    @Override protected void onResume() {
        super.onResume();
        if (nfc == null) return;
        Bundle extras = new Bundle();
        extras.putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 1000);
        nfc.enableReaderMode(this, this,
                NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, extras);
    }

    @Override protected void onPause() {
        super.onPause();
        if (nfc != null) nfc.disableReaderMode(this);
    }

    /** NFC iş parçacığında çağrılır. */
    @Override public void onTagDiscovered(Tag tag) {
        String[] input = armed;
        IsoDep isoDep = IsoDep.get(tag);
        if (input == null || busy) return;
        if (isoDep == null) { ui(() -> step("Bu kart uygun değil", "Kimlik çipi bulunamadı.")); return; }
        busy = true;
        try {
            ui(() -> { log.removeAllViews(); activeStep = null; step("Kart bulundu", "Okuma başlıyor."); });
            Verifier.Evidence ev = ChipReader.read(isoDep, input[0], input[1], input[2],
                    (title, why) -> ui(() -> step(title, why)));
            ui(() -> step("Doğrulanıyor", "İmza, sertifika zinciri, iptal listesi ve veri bütünlüğü inceleniyor."));
            Verifier.Result result = Verifier.verify(ev, trust, new Date());
            Bitmap photo = result.photoTrusted ? photo(ev.dataGroups.get(2)) : null;
            armed = null;
            ui(() -> show(result, photo));
        } catch (ChipReader.ReadException e) {
            ui(() -> {
                finishStep("✗ ");
                add(e.getMessage(), 16, RED, true);
                add("Sonuç: DOĞRULANMADI (okuma tamamlanmadı). Aynı kartı tekrar okutabilirsiniz.", 15, RED, false);
            });
        } catch (Throwable e) {
            ui(() -> add("Beklenmeyen hata, belge DOĞRULANMADI: " + e, 15, RED, true));
        } finally {
            busy = false;
        }
    }

    private void show(Verifier.Result r, Bitmap photo) {
        finishStep("• ");
        int color = r.verdict == Verdict.GERCEK ? GREEN : r.verdict == Verdict.SINIRLI ? YELLOW : RED;
        TextView banner = add(r.verdict.title + "\n" + r.verdict.advice, 18, Color.WHITE, true);
        banner.setBackgroundColor(color);
        banner.setPadding(dp(12), dp(12), dp(12), dp(12));

        for (Check c : r.checks) {
            String mark = c.status == Check.Status.OK ? "✓" : c.status == Check.Status.WARN ? "!"
                    : c.status == Check.Status.FAIL ? "✗" : "?";
            int cc = c.status == Check.Status.OK ? GREEN : c.status == Check.Status.WARN ? YELLOW : RED;
            add(mark + " " + c.title, 16, cc, true);
            add(c.message, 14, GREY, false);
        }
        if (r.signerDetails != null) {
            StringBuilder report = new StringBuilder(r.signerDetails);
            for (Check c : r.checks) report.append('\n').append(c.id).append(' ').append(c.status);
            Button copy = new Button(this);
            copy.setText("Teknik ayrıntıyı kopyala");
            copy.setOnClickListener(v -> {
                ((android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE))
                        .setPrimaryClip(android.content.ClipData.newPlainText("sertifika", report));
                copy.setText("Kopyalandı");
            });
            log.addView(copy);
            add(r.signerDetails, 12, GREY, false);
        }
        if (r.mrz == null) return;
        if (r.verdict == Verdict.DOGRULANAMADI)
            add("Aşağıdaki bilgiler kanıtlanmamıştır.", 15, RED, true);
        if (photo != null) {
            ImageView image = new ImageView(this);
            image.setImageBitmap(photo);
            image.setAdjustViewBounds(true);
            log.addView(image, new LinearLayout.LayoutParams(dp(200), LinearLayout.LayoutParams.WRAP_CONTENT));
            add("Bu fotoğrafı hem karttaki baskıyla hem karşınızdaki kişiyle karşılaştırın.", 14, Color.BLACK, true);
        } else if (r.photoTrusted) {
            add("Fotoğraf görüntülenemedi.", 14, YELLOW, true);
        }
        add("Ad: " + r.mrz.givenNames + "\nSoyad: " + r.mrz.surname
                + "\nBelge no: " + r.mrz.documentNumber
                + (r.mrz.optionalData.isEmpty() ? "" : "\nKimlik/kişisel no: " + r.mrz.optionalData)
                + "\nUyruk: " + r.mrz.nationality + "\nCinsiyet: " + r.mrz.sex, 16, Color.BLACK, false);
    }

    private static Bitmap photo(byte[] dg2) {
        if (dg2 == null) return null;
        try {
            for (FaceInfo face : new DG2File(new ByteArrayInputStream(dg2)).getFaceInfos()) {
                for (FaceImageInfo image : face.getFaceImageInfos()) {
                    byte[] bytes = new byte[image.getImageLength()];
                    new DataInputStream(image.getImageInputStream()).readFully(bytes);
                    String mime = image.getMimeType();
                    return mime.contains("jp2") || mime.contains("jpeg2000")
                            ? new JP2Decoder(bytes).decode()
                            : BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
                }
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    // ---- küçük arayüz yardımcıları ----

    private void step(String title, String why) {
        finishStep("• ");
        activeStep = add("⏳ " + title, 16, Color.BLACK, true);
        add(why, 13, GREY, false);
    }

    private void finishStep(String mark) {
        if (activeStep != null) activeStep.setText(mark + activeStep.getText().toString().substring(2));
        activeStep = null;
    }

    private void ui(Runnable r) { runOnUiThread(r); }

    private EditText input(LinearLayout parent, String hint, int type) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(type);
        e.setSaveEnabled(false);
        if (android.os.Build.VERSION.SDK_INT >= 26) e.setImportantForAutofill(8 /* NO_EXCLUDE_DESCENDANTS */);
        parent.addView(e);
        return e;
    }

    private TextView add(String s, int size, int color, boolean bold) {
        TextView t = text(s, size, color, bold);
        log.addView(t);
        return t;
    }

    private TextView text(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(bold ? 10 : 2), 0, 0);
        return t;
    }

    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
}
