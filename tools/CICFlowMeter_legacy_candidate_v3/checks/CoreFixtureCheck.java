import cic.cs.unb.ca.jnetpcap.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public class CoreFixtureCheck {
 public static void main(String[] args) throws Exception {
  final List<String> lines = new ArrayList<>(); lines.add(FlowFeature.getHeader());
  FlowGenerator gen = new FlowGenerator(true,120000000L,5000000L);
  gen.addFlowListener(f -> lines.add(f.dumpFlowBasedFeaturesEx()));
  IdGenerator ids = new IdGenerator();
  for(String line:Files.readAllLines(Paths.get(args[0]),StandardCharsets.UTF_8)) {
   String[] s=line.split("\t"); boolean f=s[1].equals("1");
   BasicPacketInfo p=new BasicPacketInfo(ids);
   p.setSrc(new byte[]{(byte)192,(byte)168,10,(byte)(f?9:3)});
   p.setDst(new byte[]{(byte)192,(byte)168,10,(byte)(f?3:9)});
   p.setSrcPort(f?1031:88);p.setDstPort(f?88:1031);p.setProtocol(6);
   p.setTimeStamp(Long.parseLong(s[0]));p.setPayloadBytes(Long.parseLong(s[2]));
   p.setHeaderBytes(Long.parseLong(s[3]));p.setTCPWindow(Integer.parseInt(s[4]));
   int b=Integer.parseInt(s[5]);p.setFlagFIN((b&1)!=0);p.setFlagSYN((b&2)!=0);
   p.setFlagRST((b&4)!=0);p.setFlagPSH((b&8)!=0);p.setFlagACK((b&16)!=0);
   p.setFlagURG((b&32)!=0);p.setFlagECE((b&64)!=0);p.setFlagCWR((b&128)!=0);
   gen.addPacket(p);
  }
  Files.write(Paths.get(args[1]),lines,StandardCharsets.UTF_8);
  gen.dumpLabeledCurrentFlow(args[1],FlowFeature.getHeader());
 }
}
