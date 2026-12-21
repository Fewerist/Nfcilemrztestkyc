package tr.kimlik.app;

import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Kartı telefona tutulduğunda NFC çipini okur ve doğrulama raporunu gösterir.
 * Aynı oturumda birden fazla okuma tetiklenmesin diye AtomicBoolean ile kilitlenir.
 */
public class NfcReadActivity extends AppCompatActivity implements NfcAdapter.ReaderCallback {

    private String[] mrzLines;
    private NfcAdapter nfcAdapter;
    private TextView header;
    private LinearLayout stepsContainer;
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private ExecutorService executor;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mrzLines = new String[]{
                getIntent().getStringExtra(MrzScanActivity.EXTRA_L1),
                getIntent().getStringExtra(MrzScanActivity.EXTRA_L2),
                getIntent().getStringExtra(MrzScanActivity.EXTRA_L3)};

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 32, 32, 32);

        header = new TextView(this);
        header.setTextSize(18);
        header.setText("Kimlik kartını telefonun arkasına yaslayın ve sabit tutun");
        root.addView(header);

        stepsContainer = new LinearLayout(this);
        stepsContainer.setOrientation(LinearLayout.VERTICAL);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(stepsContainer);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);

        nfcAdapter = NfcAdapter.getDefaultAdapter(this);
        executor = Executors.newSingleThreadExecutor();
        if (nfcAdapter == null || !nfcAdapter.isEnabled()) {
            header.setText("NFC kapalı veya desteklenmiyor. Ayarlardan NFC'yi açın.");
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (nfcAdapter != null && nfcAdapter.isEnabled()) {
            nfcAdapter.enableReaderMode(this, this,
                    NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B
                            | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (nfcAdapter != null) nfcAdapter.disableReaderMode(this);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdown();
    }

    @Override
    public void onTagDiscovered(Tag tag) {
        IsoDep isoDep = IsoDep.get(tag);
        if (isoDep == null) {
            runOnUiThread(() -> header.setText("Bu etiket bir eMRTD (IsoDep) değil"));
            return;
        }
        if (!busy.compareAndSet(false, true)) return;

        runOnUiThread(() -> {
            header.setText("Çip okunuyor, kartı sabit tutun...");
            stepsContainer.removeAllViews();
        });
        executor.execute(() -> {
            try {
                EmrtdVerifier.Report report = EmrtdVerifier.run(isoDep, mrzLines);
                runOnUiThread(() -> show(report));
            } catch (Throwable t) {
                // Arka plan thread'inde yakalanmayan hata uygulamayı düşürmesin; ekranda göster
                runOnUiThread(() -> {
                    stepsContainer.removeAllViews();
                    header.setText("Okuma sırasında beklenmeyen hata oluştu");
                    TextView tv = new TextView(this);
                    tv.setTextSize(14);
                    tv.setText(t.getClass().getSimpleName() + ": " + t.getMessage());
                    stepsContainer.addView(tv);
                });
            } finally {
                busy.set(false);
            }
        });
    }

    private void show(EmrtdVerifier.Report report) {
        stepsContainer.removeAllViews();
        EmrtdVerifier.Status status = report.status();
        switch (status) {
            case VERIFIED:
                header.setText("DOĞRULANDI: kamera MRZ'si ile NFC çipi eşleşti");
                break;
            case PARTIAL:
                header.setText("KISMİ: temel kontroller geçti, bazı adımlar atlandı");
                break;
            default:
                header.setText("DOĞRULANAMADI: en az bir kontrol başarısız");
        }
        for (EmrtdVerifier.Step s : report.steps) {
            TextView tv = new TextView(this);
            tv.setTextSize(15);
            tv.setPadding(0, 16, 0, 16);
            String icon = s.skipped ? "⏭ " : (s.ok ? "✔ " : "✖ ");
            tv.setText(icon + s.name + "\n    " + s.detail);
            stepsContainer.addView(tv);
        }
    }
}
