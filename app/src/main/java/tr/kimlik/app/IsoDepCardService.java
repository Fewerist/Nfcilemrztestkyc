package tr.kimlik.app;

import android.nfc.TagLostException;
import android.nfc.tech.IsoDep;

import net.sf.scuba.smartcards.CardService;
import net.sf.scuba.smartcards.CardServiceException;
import net.sf.scuba.smartcards.CommandAPDU;
import net.sf.scuba.smartcards.ISO14443Type;
import net.sf.scuba.smartcards.ResponseAPDU;

import java.io.IOException;

/**
 * Android NFC IsoDep üzerinden çalışan SCUBA CardService uygulaması.
 * scuba-smartcards sürümlerinde hazır bir IsoDepCardService bulunmadığı için burada yazılmıştır.
 */
public class IsoDepCardService extends CardService {

    private final IsoDep isoDep;

    public IsoDepCardService(IsoDep isoDep) {
        this.isoDep = isoDep;
    }

    @Override
    public void open() throws CardServiceException {
        try {
            if (!isoDep.isConnected()) {
                isoDep.connect();
            }
            state = SESSION_STARTED_STATE;
        } catch (IOException e) {
            throw new CardServiceException("IsoDep bağlantısı kurulamadı: " + e.getMessage(), e);
        }
    }

    @Override
    public boolean isOpen() {
        return isoDep.isConnected();
    }

    @Override
    public ResponseAPDU transmit(CommandAPDU capdu) throws CardServiceException {
        try {
            byte[] response = isoDep.transceive(capdu.getBytes());
            return new ResponseAPDU(response);
        } catch (IOException e) {
            throw new CardServiceException("APDU gönderilemedi: " + e.getMessage(), e);
        }
    }

    @Override
    public byte[] getATR() throws CardServiceException {
        byte[] hist = isoDep.getHistoricalBytes();
        return hist != null ? hist : new byte[0];
    }

    @Override
    public ISO14443Type getISO14443Type() throws CardServiceException {
        return ISO14443Type.TYPE_A;
    }

    @Override
    public void close() {
        try {
            isoDep.close();
        } catch (IOException ignored) {
            // bağlantı zaten kapanmış olabilir
        }
        state = SESSION_STOPPED_STATE;
    }

    @Override
    public boolean isConnectionLost(Exception e) {
        return e instanceof TagLostException;
    }
}
