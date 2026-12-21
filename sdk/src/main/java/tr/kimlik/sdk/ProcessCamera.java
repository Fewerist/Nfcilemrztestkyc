package tr.kimlik.sdk;

import android.Manifest;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.PackageManager;
import android.util.AttributeSet;
import android.util.Log;
import android.widget.FrameLayout;

import androidx.annotation.OptIn;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ExperimentalGetImage;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.LifecycleOwner;

import com.google.common.util.concurrent.ListenableFuture;
import com.google.mlkit.vision.common.InputImage;
import com.google.mlkit.vision.text.Text;
import com.google.mlkit.vision.text.TextRecognition;
import com.google.mlkit.vision.text.TextRecognizer;
import com.google.mlkit.vision.text.latin.TextRecognizerOptions;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import tr.kimlik.mrz.MrzData;
import tr.kimlik.mrz.MrzFinder;
import tr.kimlik.mrz.MrzParser;

/**
 * MRZ tarayan kamera görünümü. XML'e eklenir; kamera iznini uygulama ister.
 * İzin verildikten sonra start() çağrılır. Aynı MRZ iki karede görülünce sonuç döner ve kamera durur.
 */
public class ProcessCamera extends FrameLayout {

    private static final String TAG = "KimlikSdk";

    private final PreviewView previewView;
    private ScanResultInterface scanResultInterface;
    private volatile CardType cardType = CardType.IdCard;
    private ProcessCameraProvider provider;
    private ExecutorService executor;
    private TextRecognizer recognizer;
    private volatile boolean scanning;
    private String[] lastCandidate;

    public ProcessCamera(Context context, AttributeSet attrs) {
        super(context, attrs);
        previewView = new PreviewView(context);
        // TextureView, diğer görünümlerle sorunsuz gizlenip gösterilir
        previewView.setImplementationMode(PreviewView.ImplementationMode.COMPATIBLE);
        addView(previewView, new LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT));
    }

    public void setCardType(CardType cardType) {
        this.cardType = cardType;
        lastCandidate = null;
    }

    public void setScanResultInterface(ScanResultInterface scanResultInterface) {
        this.scanResultInterface = scanResultInterface;
    }

    /** Taramayı başlatır. İzin yoksa hiçbir şey yapmaz. */
    public void start() {
        if (scanning || ContextCompat.checkSelfPermission(getContext(), Manifest.permission.CAMERA)
                != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        scanning = true;
        lastCandidate = null;
        if (executor == null) executor = Executors.newSingleThreadExecutor();
        if (recognizer == null) {
            recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS);
        }
        ListenableFuture<ProcessCameraProvider> future = ProcessCameraProvider.getInstance(getContext());
        future.addListener(() -> {
            if (!scanning) return;
            try {
                provider = future.get();
                Preview preview = new Preview.Builder().build();
                preview.setSurfaceProvider(previewView.getSurfaceProvider());
                ImageAnalysis analysis = new ImageAnalysis.Builder()
                        .setTargetResolution(new android.util.Size(720, 1280))
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build();
                analysis.setAnalyzer(executor, this::analyze);
                provider.unbindAll();
                provider.bindToLifecycle(lifecycleOwner(), CameraSelector.DEFAULT_BACK_CAMERA,
                        preview, analysis);
            } catch (Exception e) {
                scanning = false;
                Log.e(TAG, "Kamera başlatılamadı", e);
            }
        }, ContextCompat.getMainExecutor(getContext()));
    }

    public void stop() {
        scanning = false;
        if (provider != null) provider.unbindAll();
    }

    @Override
    protected void onDetachedFromWindow() {
        stop();
        if (executor != null) executor.shutdown();
        if (recognizer != null) recognizer.close();
        executor = null;
        recognizer = null;
        super.onDetachedFromWindow();
    }

    private LifecycleOwner lifecycleOwner() {
        Context c = getContext();
        while (c instanceof ContextWrapper) {
            if (c instanceof LifecycleOwner) return (LifecycleOwner) c;
            c = ((ContextWrapper) c).getBaseContext();
        }
        throw new IllegalStateException("ProcessCamera bir AppCompatActivity içinde kullanılmalı");
    }

    @OptIn(markerClass = ExperimentalGetImage.class)
    private void analyze(ImageProxy proxy) {
        TextRecognizer current = recognizer;
        if (!scanning || current == null || proxy.getImage() == null) {
            proxy.close();
            return;
        }
        InputImage image = InputImage.fromMediaImage(
                proxy.getImage(), proxy.getImageInfo().getRotationDegrees());
        current.process(image)
                .addOnSuccessListener(this::handle)
                .addOnCompleteListener(task -> proxy.close());
    }

    private void handle(Text text) {
        if (!scanning) return;
        List<String> lines = new ArrayList<>();
        for (Text.TextBlock block : text.getTextBlocks()) {
            for (Text.Line line : block.getLines()) lines.add(line.getText());
        }
        String[] candidate = MrzFinder.find(lines, cardType == CardType.Passport);
        if (candidate == null) return;
        if (!Arrays.equals(lastCandidate, candidate)) {
            lastCandidate = candidate;
            return;
        }
        try {
            PassportModel model = toModel(candidate);
            stop();
            if (scanResultInterface != null) scanResultInterface.result(model);
        } catch (MrzParser.ParseException e) {
            lastCandidate = null;
        }
    }

    private static PassportModel toModel(String[] lines) throws MrzParser.ParseException {
        MrzData d = MrzParser.parseLines(lines);
        PassportModel m = new PassportModel();
        m.setDocumentCode(d.documentCode);
        m.setIssuingState(d.issuingState);
        m.setDocumentNumber(d.documentNumber);
        m.setDateOfBirth(d.birthDate);
        m.setGender(d.sex);
        m.setDateOfExpiry(d.expiryDate);
        m.setNationality(d.nationality);
        m.setOptionalData1(d.optionalData1);
        m.setOptionalData2(d.optionalData2);
        m.setPrimaryIdentifier(d.primaryName);
        m.setSecondaryIdentifier(d.secondaryName);
        m.setLastName(d.primaryName);
        m.setFirstName(d.secondaryName);
        m.setMrz(String.join("\n", lines));
        return m;
    }
}
