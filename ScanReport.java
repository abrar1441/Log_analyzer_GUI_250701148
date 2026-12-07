import java.util.*;

class ScanReport {

    int totalPackets;
    int tcpPackets;
    int udpPackets;

    List<PacketInfo> packets = new ArrayList<>();
    List<String> alerts = new ArrayList<>();

    void display() {

        System.out.println("\n========== SCAN REPORT ==========");

        System.out.println("Total packets : " + totalPackets);
        System.out.println("TCP packets   : " + tcpPackets);
        System.out.println("UDP packets   : " + udpPackets);

        System.out.println("\n========== THREAT ALERTS ==========");

        if (alerts.isEmpty()) {
            System.out.println("No suspicious patterns detected.");
        } else {
            for (String alert : alerts) {
                System.out.println("[WARNING] " + alert);
            }
        }

        System.out.println("\n==================================");
    }
}
