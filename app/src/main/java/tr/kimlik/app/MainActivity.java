package tr.kimlik.app;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.nfc.NfcAdapter;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.RadioGroup;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;

import tr.kimlik.sdk.CardType;
import tr.kimlik.sdk.PassportModel;
import tr.kimlik.sdk.ProcessCamera;
import tr.kimlik.sdk.VerificationResult;
import tr.kimlik.sdk.nfc.NfcConnection;
import tr.kimlik.sdk.nfc.NfcInterface;

/** SDK kullanım örneği: MRZ tara -> NFC ile çipi oku -> sonucu göster. */
public class MainActivity extends AppCompatActivity {

    private final NfcConnection nfc = NfcConnection.getInstance();
    private ProcessCamera camera;
    private TextView status;
    private TextView details;
    private ImageView photo;
    private View resultScroll;

    private final ActivityResultLauncher<String> permission = registerForActivityResult(
            new ActivityResultContracts.RequestPermission(), granted -> {
                if (granted) camera.start();
                else status.setText("Tarama için kamera izni gerekli");
            });

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        camera = findViewById(R.id.camera);
        status = findViewById(R.id.status);
        details = findViewById(R.id.details);
        photo = findViewById(R.id.photo);
        resultScroll = findViewById(R.id.resultScroll);

        nfc.init(getApplicationContext(), this);
        nfc.setNfcInterface(new NfcInterface() {
            @Override
            public void result(PassportModel data) {
                show(data);
            }

            @Override
            public void steps(String file, String state) {
                status.setText("Çip okunuyor, kartı sabit tutun: " + file + " " + state);
            }

            @Override
            public void error(Exception ex, String message) {
                status.setText("Okuma başarısız. Belgeyi tekrar yaklaştırın.\n" + message);
            }
        });

        camera.setScanResultInterface(model -> {
            nfc.setPassportModel(model);
            camera.setVisibility(View.GONE);
            NfcAdapter adapter = NfcAdapter.getDefaultAdapter(this);
            status.setText(adapter != null && adapter.isEnabled()
                    ? "MRZ okundu. Belgeyi telefonun arkasına yaslayın."
                    : "MRZ okundu ama NFC kapalı veya desteklenmiyor. NFC'yi açın.");
        });

        ((RadioGroup) findViewById(R.id.cardType))
                .setOnCheckedChangeListener((group, id) -> restart());
        findViewById(R.id.restart).setOnClickListener(v -> restart());
        restart();
    }

    private void restart() {
        boolean passport = ((RadioGroup) findViewById(R.id.cardType))
                .getCheckedRadioButtonId() == R.id.passport;
        nfc.setPassportModel(null);
        camera.stop();
        camera.setCardType(passport ? CardType.Passport : CardType.IdCard);
        camera.setVisibility(View.VISIBLE);
        resultScroll.setVisibility(View.GONE);
        photo.setImageBitmap(null);
        details.setText("");
        status.setText(passport
                ? "Pasaportun fotoğraflı sayfasındaki alt iki satırı kameraya gösterin"
                : "Kimlik kartının arkasındaki MRZ alanını kameraya gösterin");
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED) {
            camera.start();
        } else {
            permission.launch(Manifest.permission.CAMERA);
        }
    }

    private void show(PassportModel data) {
        VerificationResult check = data.getVerification();
        switch (check.getStatus()) {
            case VERIFIED:
                status.setText("DOĞRULANDI");
                break;
            case PARTIAL:
                status.setText("KISMİ: temel kontroller geçti, bazı adımlar atlandı");
                break;
            default:
                status.setText("DOĞRULANAMADI: en az bir kontrol başarısız");
        }
        StringBuilder text = new StringBuilder();
        line(text, "Ad", data.getFirstName());
        line(text, "Soyad", data.getLastName());
        line(text, "Belge no", data.getDocumentNumber());
        line(text, "Kimlik no", data.getPersonalNumber());
        line(text, "Doğum tarihi", date(data, data.getDateOfBirth()));
        line(text, "Geçerlilik", date(data, data.getDateOfExpiry()));
        line(text, "Cinsiyet", data.getGender());
        line(text, "Uyruk", data.getNationality());
        line(text, "Veren makam", data.getIssuingAuthority());
        text.append('\n');
        for (VerificationResult.Step s : check.getSteps()) {
            text.append(s.skipped ? "⏭ " : s.ok ? "✔ " : "✖ ")
                    .append(s.name).append("\n    ").append(s.detail).append('\n');
        }
        details.setText(text);
        photo.setImageBitmap(data.getBiometricImage());
        resultScroll.setVisibility(View.VISIBLE);
    }

    private static void line(StringBuilder text, String label, String value) {
        if (value != null && !value.isEmpty()) {
            text.append(label).append(": ").append(value).append('\n');
        }
    }

    private static String date(PassportModel data, String value) {
        try {
            return data.changeDateFormat(value, "dd.MM.yyyy");
        } catch (Exception e) {
            return value;
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        nfc.onResume();
    }

    @Override
    protected void onPause() {
        nfc.onPause();
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        nfc.onNewIntent(intent);
    }

    @Override
    protected void onDestroy() {
        nfc.setNfcInterface(null);
        nfc.setPassportModel(null);
        super.onDestroy();
    }
}
