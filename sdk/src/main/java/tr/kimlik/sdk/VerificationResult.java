package tr.kimlik.sdk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Çip okuması sırasında yapılan kontrollerin sonucu. Atlanan kontrol başarılı sayılmaz. */
public final class VerificationResult {

    public enum Status { VERIFIED, PARTIAL, FAILED }

    public static final class Step {
        public final String name;
        public final boolean ok;
        public final boolean skipped;
        public final String detail;

        private Step(String name, boolean ok, boolean skipped, String detail) {
            this.name = name;
            this.ok = ok;
            this.skipped = skipped;
            this.detail = detail;
        }
    }

    private final List<Step> steps = new ArrayList<>();

    public void pass(String name, String detail) { steps.add(new Step(name, true, false, detail)); }
    public void fail(String name, String detail) { steps.add(new Step(name, false, false, detail)); }
    public void skip(String name, String detail) { steps.add(new Step(name, false, true, detail)); }

    public List<Step> getSteps() { return Collections.unmodifiableList(steps); }

    public Status getStatus() {
        if (steps.isEmpty()) return Status.FAILED;
        boolean skipped = false;
        for (Step s : steps) {
            if (s.skipped) skipped = true;
            else if (!s.ok) return Status.FAILED;
        }
        return skipped ? Status.PARTIAL : Status.VERIFIED;
    }
}
