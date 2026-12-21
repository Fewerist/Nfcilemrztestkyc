package tr.kimlik.app;

import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;

/**
 * Akış: (1) kameradan MRZ okuma  ->  (2) NFC ile çip okuma ve MRZ çapraz doğrulama.
 */
public class MainActivity extends AppCompatActivity {

    private final ActivityResultLauncher<Intent> mrzLauncher = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(),
            result -> {
                if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                    Intent next = new Intent(this, NfcReadActivity.class);
                    next.putExtra(MrzScanActivity.EXTRA_L1, result.getData().getStringExtra(MrzScanActivity.EXTRA_L1));
                    next.putExtra(MrzScanActivity.EXTRA_L2, result.getData().getStringExtra(MrzScanActivity.EXTRA_L2));
                    next.putExtra(MrzScanActivity.EXTRA_L3, result.getData().getStringExtra(MrzScanActivity.EXTRA_L3));
                    startActivity(next);
                }
            });

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 96, 48, 48);

        TextView title = new TextView(this);
        title.setTextSize(22);
        title.setText("Kimlik NFC Doğrulama");
        root.addView(title);

        TextView info = new TextView(this);
        info.setTextSize(15);
        info.setPadding(0, 24, 0, 48);
        info.setText("1) Kimlik kartının arkasındaki MRZ alanını kamerayla okutun.\n"
                + "2) Kartı telefonun arkasına yaslayıp NFC çipini okutun.\n"
                + "3) MRZ ile çip verisi birbiriyle doğrulanır.");
        root.addView(info);

        Button start = new Button(this);
        start.setText("Taramaya başla");
        start.setOnClickListener(v -> mrzLauncher.launch(new Intent(this, MrzScanActivity.class)));
        root.addView(start);

        setContentView(root);
    }
}
