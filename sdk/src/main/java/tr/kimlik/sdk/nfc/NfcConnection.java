package tr.kimlik.sdk.nfc;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.lang.ref.WeakReference;
import java.security.Security;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import tr.kimlik.sdk.PassportModel;

/**
 * NFC bağlantısı. Activity içinde: onCreate -> init, onResume, onPause, onNewIntent.
 * Okumadan önce MRZ taramasından gelen PassportModel setPassportModel ile verilir.
 */
public class NfcConnection {

    public static final String PARAM_DOC_NUM = "DOC_NUM";
    public static final String PARAM_DOB = "DOB";
    public static final String PARAM_DOE = "DOE";

    private static final NfcConnection INSTANCE = new NfcConnection();

    public NfcInterface nfcInterface;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private volatile PassportModel passportModel;
    private WeakReference<Activity> activityRef = new WeakReference<>(null);
    private NfcAdapter adapter;

    public static NfcConnection getInstance() {
        return INSTANCE;
    }

    public void init(Context context, Activity activity) {
        activityRef = new WeakReference<>(activity);
        adapter = NfcAdapter.getDefaultAdapter(context.getApplicationContext());
        // Android'in kırpılmış "BC" sağlayıcısı PACE için yetersizdir
        if (!(Security.getProvider("BC") instanceof BouncyCastleProvider)) {
            Security.removeProvider("BC");
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public PassportModel getPassportModel() {
        return passportModel;
    }

    public void setPassportModel(PassportModel passportModel) {
        this.passportModel = passportModel;
    }

    public void setNfcInterface(NfcInterface nfcInterface) {
        this.nfcInterface = nfcInterface;
    }

    public void onResume() {
        Activity activity = activityRef.get();
        if (activity == null || adapter == null || !adapter.isEnabled()) return;
        Intent intent = new Intent(activity, activity.getClass())
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        int flags = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ? PendingIntent.FLAG_MUTABLE : 0;
        PendingIntent pending = PendingIntent.getActivity(activity, 0, intent, flags);
        adapter.enableForegroundDispatch(activity, pending, null, null);
    }

    public void onPause() {
        Activity activity = activityRef.get();
        if (activity != null && adapter != null) stopForegroundDispatch(activity, adapter);
    }

    public static void stopForegroundDispatch(Activity activity, NfcAdapter adapter) {
        adapter.disableForegroundDispatch(activity);
    }

    @SuppressWarnings("deprecation")
    public void onNewIntent(Intent intent) {
        Tag tag = intent.getParcelableExtra(NfcAdapter.EXTRA_TAG);
        PassportModel scanned = passportModel;
        if (tag == null || scanned == null) return;
        IsoDep isoDep = IsoDep.get(tag);
        if (isoDep == null) {
            fail(new IllegalStateException("Bu etiket çipli kimlik veya pasaport değil"));
            return;
        }
        if (!busy.compareAndSet(false, true)) return;
        executor.execute(() -> {
            try {
                PassportModel data = new ChipReader(isoDep, scanned, (file, status) -> main.post(() -> {
                    if (nfcInterface != null) nfcInterface.steps(file, status);
                })).read();
                main.post(() -> {
                    if (nfcInterface != null) nfcInterface.result(data);
                });
            } catch (Throwable t) {
                fail(t instanceof Exception ? (Exception) t : new RuntimeException(t));
            } finally {
                busy.set(false);
            }
        });
    }

    private void fail(Exception e) {
        main.post(() -> {
            if (nfcInterface != null) {
                nfcInterface.error(e, e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        });
    }
}
