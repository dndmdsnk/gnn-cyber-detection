import cic.cs.unb.ca.jnetpcap.*;
import java.nio.file.*;import java.nio.charset.StandardCharsets;import java.util.*;import java.net.*;
public class LongCoreCheck {
 public static void main(String[] args) throws Exception {
  final List<String> lines=new ArrayList<>();lines.add(FlowFeature.getHeader());
  FlowGenerator gen=new FlowGenerator(true,120000000L,5000000L);
  gen.addFlowListener(f -> lines.add(f.dumpFlowBasedFeaturesEx()));IdGenerator ids=new IdGenerator();
  for(String line:Files.readAllLines(Paths.get(args[0]),StandardCharsets.UTF_8)){
   String[] s=line.split("\t");BasicPacketInfo p=new BasicPacketInfo(ids);
   p.setTimeStamp(Long.parseLong(s[0]));p.setSrc(InetAddress.getByName(s[1]).getAddress());p.setSrcPort(Integer.parseInt(s[2]));
   p.setDst(InetAddress.getByName(s[3]).getAddress());p.setDstPort(Integer.parseInt(s[4]));p.setProtocol(Integer.parseInt(s[5]));
   p.setPayloadBytes(Long.parseLong(s[6]));p.setHeaderBytes(Long.parseLong(s[7]));p.setTCPWindow(Integer.parseInt(s[8]));
   int b=Integer.parseInt(s[9]);p.setFlagFIN((b&1)!=0);p.setFlagSYN((b&2)!=0);p.setFlagRST((b&4)!=0);p.setFlagPSH((b&8)!=0);p.setFlagACK((b&16)!=0);p.setFlagURG((b&32)!=0);p.setFlagECE((b&64)!=0);p.setFlagCWR((b&128)!=0);gen.addPacket(p);
  }
  Files.write(Paths.get(args[1]),lines,StandardCharsets.UTF_8);gen.dumpLabeledCurrentFlow(args[1],FlowFeature.getHeader());
 }
}
