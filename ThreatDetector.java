import java.util.*;

class ThreatDetector {

    public void detect(ScanReport report) {

        Map<String, Set<Integer>> synPorts = new HashMap<>();
        Map<String, Set<Integer>> udpPorts = new HashMap<>();

        Map<String, Integer> udpCount = new HashMap<>();
        Map<String, Integer> tcpAttempts = new HashMap<>();

        for (PacketInfo packet : report.packets) {

            String ip = packet.sourceIP;


            if (packet.protocol.equals("TCP")
                    && packet.syn && !packet.ack) {

                synPorts.computeIfAbsent(
                        ip, k -> new HashSet<>()
                ).add(packet.destinationPort);

                tcpAttempts.merge(ip, 1, Integer::sum);
            }


            if (packet.protocol.equals("UDP")) {

                udpPorts.computeIfAbsent(
                        ip, k -> new HashSet<>()
                ).add(packet.destinationPort);

                udpCount.merge(ip, 1, Integer::sum);
            }
        }


        for (String ip : synPorts.keySet()) {

            int ports = synPorts.get(ip).size();

            if (ports > 10) {
                report.alerts.add(
                        "Possible TCP SYN scan from " + ip
                        + " (" + ports + " destination ports)"
                );
            }
        }

        for (String ip : udpPorts.keySet()) {

            int ports = udpPorts.get(ip).size();

            if (ports > 10) {
                report.alerts.add(
                        "Possible UDP scan from " + ip
                        + " (" + ports + " destination ports)"
                );
            }
        }

        for (String ip : udpCount.keySet()) {
            int count = udpCount.get(ip);
            if (count > 100) {
                report.alerts.add(
                        "Possible UDP flood from " + ip
                        + " (" + count + " UDP packets)"
                );
            }
        }
        for (String ip : tcpAttempts.keySet()) {
            int count = tcpAttempts.get(ip);
            if (count > 50) {
                report.alerts.add(
                        "High number of TCP SYN attempts from "
                        + ip + " (" + count + " attempts)"
                );
            }
        }
    }
}
