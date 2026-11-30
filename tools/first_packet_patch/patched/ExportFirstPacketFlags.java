package cic.cs.unb.ca.jnetpcap;

/** Immutable-after-capture metadata; does not change normal flag counters. */
public final class ExportFirstPacketFlags {
    private int[] bits;

    public void capture(boolean fin, boolean syn, boolean rst, boolean psh,
                        boolean ack, boolean urg, boolean cwr, boolean ece) {
        if (bits != null) {
            return;
        }
        bits = new int[] {
            fin ? 1 : 0, syn ? 1 : 0, rst ? 1 : 0, psh ? 1 : 0,
            ack ? 1 : 0, urg ? 1 : 0, cwr ? 1 : 0, ece ? 1 : 0
        };
    }

    public String toCsv() {
        if (bits == null) {
            throw new IllegalStateException("First-packet flags not captured");
        }
        StringBuilder csv = new StringBuilder();
        for (int i = 0; i < bits.length; i++) {
            if (i > 0) {
                csv.append(',');
            }
            csv.append(bits[i]);
        }
        return csv.toString();
    }
}
