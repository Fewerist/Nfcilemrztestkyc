package tr.kimlik.app;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ExperimentalGetImage;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;

import com.google.android.gms.tasks.Task;
import com.google.mlkit.vision.common.InputImage;
import com.google.mlkit.vision.text.Text;
import com.google.mlkit.vision.text.TextRecognition;
import com.google.mlkit.vision.text.TextRecognizer;
import com.google.mlkit.vision.text.latin.TextRecognizerOptions;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import tr.kimlik.mrz.MrzData;
import tr.kimlik.mrz.MrzParser;

/**
 * Kimlik kartının arkasındaki 3 satırlık MRZ'yi kamerayla okur.
 * Aynı MRZ iki ardışık karede birebir tutarlı çıkmadan sonuç döndürmez (OCR hatalarına karşı).
 */
public class MrzScanActivity extends AppCompatActivity {

    private static final String TAG = "MrzScan";
    public static final String EXTRA_L1 = "mrz_l1";
    public static final String EXTRA_L2 = "mrz_l2";
    public static final String EXTRA_L3 = "mrz_l3";

    private TextView status;
    private PreviewView previewView;
    private ExecutorService analysisExecutor;
    private TextRecognizer recognizer;
    private volatile boolean done = false;
    private String[] lastCandidate = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        previewView = new PreviewView(this);
        status = new TextView(this);
        status.setPadding(32, 32, 32, 32);
        status.setTextSize(16);
        status.setText("Kimlik kartının arkasındaki MRZ alanını kadraja getirin");

        android.widget.LinearLayout root = new android.widget.LinearLayout(this);
        root.setOrientation(android.widget.LinearLayout.VERTICAL);
        root.addView(previewView, new android.widget.LinearLayout.LayoutParams(
                android.widget.LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        root.addView(status, new android.widget.LinearLayout.LayoutParams(
                android.widget.LinearLayout.LayoutParams.MATCH_PARENT,
                android.widget.LinearLayout.LayoutParams.WRAP_CONTENT));
        setContentView(root);

        recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS);
        analysisExecutor = Executors.newSingleThreadExecutor();

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED) {
            startCamera();
        } else {
            ActivityCompat.requestPermissions(this, new String[]{Manifest.permission.CAMERA}, 10);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, @NonNull String[] permissions,
                                           @NonNull int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == 10 && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            startCamera();
        } else {
            Toast.makeText(this, "Kamera izni gerekli", Toast.LENGTH_LONG).show();
            finish();
        }
    }

    private void startCamera() {
        com.google.common.util.concurrent.ListenableFuture<ProcessCameraProvider> future =
                ProcessCameraProvider.getInstance(this);
        future.addListener(() -> {
            try {
                ProcessCameraProvider provider = future.get();
                Preview preview = new Preview.Builder().build();
                preview.setSurfaceProvider(previewView.getSurfaceProvider());

                ImageAnalysis analysis = new ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build();
                analysis.setAnalyzer(analysisExecutor, this::analyze);

                provider.unbindAll();
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis);
            } catch (Exception e) {
                Log.e(TAG, "Kamera başlatılamadı", e);
                finish();
            }
        }, ContextCompat.getMainExecutor(this));
    }

    @ExperimentalGetImage
    private void analyze(ImageProxy imageProxy) {
        if (done || imageProxy.getImage() == null) {
            imageProxy.close();
            return;
        }
        InputImage image = InputImage.fromMediaImage(
                imageProxy.getImage(), imageProxy.getImageInfo().getRotationDegrees());
        Task<Text> task = recognizer.process(image);
        task.addOnSuccessListener(text -> handleText(text))
            .addOnCompleteListener(t -> imageProxy.close());
    }

    private void handleText(Text text) {
        List<String> lines = new ArrayList<>();
        for (Text.TextBlock block : text.getTextBlocks()) {
            for (Text.Line line : block.getLines()) {
                lines.add(line.getText());
            }
        }
        String[] candidate = findTd1(lines);
        if (candidate == null) return;

        if (lastCandidate != null && java.util.Arrays.equals(lastCandidate, candidate)) {
            done = true;
            runOnUiThread(() -> onMrzConfirmed(candidate));
        } else {
            lastCandidate = candidate;
            runOnUiThread(() -> status.setText("MRZ okunuyor, sabit tutun..."));
        }
    }

    /** OCR satırlarından ardışık üç adet 30 karakterlik TD1 MRZ'yi bulup geçerli olanı döndürür. */
    static String[] findTd1(List<String> rawLines) {
        List<String> norm = new ArrayList<>();
        for (String raw : rawLines) {
            String n = raw.toUpperCase().replace(' ', '<').replaceAll("[^A-Z0-9<]", "");
            if (n.length() == 30) norm.add(n);
        }
        for (int i = 0; i + 2 < norm.size(); i++) {
            String[] c = {norm.get(i), norm.get(i + 1), norm.get(i + 2)};
            try {
                MrzParser.parse(c[0], c[1], c[2]);   // check digit'ler geçerliyse aday
                return c;
            } catch (MrzParser.ParseException ignored) {
                // sonraki üçlüye bak
            }
        }
        return null;
    }

    private void onMrzConfirmed(String[] c) {
        Intent data = new Intent();
        data.putExtra(EXTRA_L1, c[0]);
        data.putExtra(EXTRA_L2, c[1]);
        data.putExtra(EXTRA_L3, c[2]);
        setResult(RESULT_OK, data);
        finish();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (analysisExecutor != null) analysisExecutor.shutdown();
        if (recognizer != null) recognizer.close();
    }
}
