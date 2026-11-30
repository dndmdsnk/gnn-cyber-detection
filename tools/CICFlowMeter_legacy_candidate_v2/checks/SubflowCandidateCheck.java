import cic.cs.unb.ca.jnetpcap.*;
public class SubflowCandidateCheck {
 private static final IdGenerator IDS = new IdGenerator();
 private static BasicPacketInfo packet(long t) {
  BasicPacketInfo p = new BasicPacketInfo(IDS);
  p.setSrc(new byte[]{10,0,0,1}); p.setDst(new byte[]{10,0,0,2});
  p.setSrcPort(1234); p.setDstPort(80); p.setProtocol(6);
  p.setTimeStamp(t); p.setPayloadBytes(6); p.setHeaderBytes(20);
  return p;
 }
 public static void main(String[] args) {
  BasicFlow f = new BasicFlow(true,packet(10000000L),5000000L);
  if(f.getSflow_fpackets()!=1 || f.getSflow_fbytes()!=6) throw new AssertionError("First subflow not counted");
  f.addPacket(packet(11000000L));
  if(f.getSflow_fpackets()!=2 || f.getSflow_fbytes()!=12) throw new AssertionError("Exact 1s gap must not start subflow");
  f.addPacket(packet(12000001L));
  if(f.getSflow_fpackets()!=1 || f.getSflow_fbytes()!=9) throw new AssertionError("Greater-than-1s gap must start second subflow; integer division retained");
  System.out.println("PASS: initial subflow, exact 1-second boundary, greater-than-1-second boundary.");
  System.out.println("Synthetic semantics test only; not validation against historical long-flow CSVs.");
 }
}
