package cic.cs.unb.ca.jnetpcap;

/** Dependency-free check, compiled and run by install_patch.py with your JDK. */
public final class ExportFirstPacketFlagsCheck {
    public static void main(String[] args) {
        boolean rejected = false;
        try {
            new ExportFirstPacketFlags().toCsv();
        } catch (IllegalStateException expected) {
            rejected = true;
        }
        if (!rejected) {
            throw new AssertionError("Uncaptured metadata must be rejected");
        }
        for (int mask = 0; mask < 256; mask++) {
            boolean[] flags = new boolean[8];
            StringBuilder expected = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                flags[i] = (mask & (1 << i)) != 0;
                if (i > 0) {
                    expected.append(',');
                }
                expected.append(flags[i] ? 1 : 0);
            }
            ExportFirstPacketFlags snapshot = new ExportFirstPacketFlags();
            snapshot.capture(flags[0], flags[1], flags[2], flags[3],
                             flags[4], flags[5], flags[6], flags[7]);
            if (!snapshot.toCsv().equals(expected.toString())) {
                throw new AssertionError("Incorrect flag order or values: " + mask);
            }
            snapshot.capture(!flags[0], !flags[1], !flags[2], !flags[3],
                             !flags[4], !flags[5], !flags[6], !flags[7]);
            if (!snapshot.toCsv().equals(expected.toString())) {
                throw new AssertionError("Later flags replaced first packet: " + mask);
            }
        }
        System.out.println("FIRST-PACKET SNAPSHOT CHECKS PASSED (256 flag combinations)");
    }
}
