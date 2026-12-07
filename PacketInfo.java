class PacketInfo {

    String sourceIP;
    String destinationIP;

    int sourcePort;
    int destinationPort;

    String protocol;
    boolean syn;
    boolean ack;

    PacketInfo(String sourceIP, String destinationIP,
               int sourcePort, int destinationPort,
               String protocol, boolean syn, boolean ack) {

        this.sourceIP = sourceIP;
        this.destinationIP = destinationIP;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.protocol = protocol;
        this.syn = syn;
        this.ack = ack;
    }
}
