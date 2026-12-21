package tr.kimlik.mrz;

import java.util.ArrayList;
import java.util.List;

/** OCR satırları içinden check digit'leri geçerli bir MRZ bulur. */
public final class MrzFinder {

    private MrzFinder() {}

    /** @return TD1 için 3, pasaport için 2 satır; bulunamazsa null */
    public static String[] find(List<String> rawLines, boolean passport) {
        int length = passport ? 44 : 30;
        int count = passport ? 2 : 3;
        int nameLine = passport ? 0 : 2;

        List<String> lines = new ArrayList<>();
        for (String raw : rawLines) {
            String n = raw.toUpperCase(java.util.Locale.ROOT).replace("«", "<<")
                    .replace(" ", "").replaceAll("[^A-Z0-9<]", "");
            if (n.length() >= length * 2 / 3 && n.length() <= length) lines.add(n);
        }
        for (int i = 0; i + count <= lines.size(); i++) {
            String[] c = new String[count];
            boolean fits = true;
            for (int j = 0; j < count; j++) {
                String line = lines.get(i + j);
                // OCR sondaki '<' dolgularını sık sık düşürür; yalnızca ad satırı tamamlanır
                if (j == nameLine && line.contains("<<")) {
                    while (line.length() < length) line += "<";
                }
                if (line.length() != length) fits = false;
                c[j] = line;
            }
            if (!fits) continue;
            try {
                MrzParser.parseLines(c);
                return c;
            } catch (MrzParser.ParseException ignored) {
                // sonraki satır grubuna bak
            }
        }
        return null;
    }
}
