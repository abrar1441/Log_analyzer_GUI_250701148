import java.io.*;
import java.nio.*;
import java.util.*;

class PcapAnalyzer {

    public ScanReport analyze(String filePath) {

        ScanReport report = new ScanReport();

        try {

            byte[] data = java.nio.file.Files.readAllBytes(
                    java.nio.file.Paths.get(filePath));

            if (data.length < 24) {
                System.out.println("Invalid PCAP file.");
                return report;
            }


            int magic = ((data[0] & 255) << 24)
                    | ((data[1] & 255) << 16)
                    | ((data[2] & 255) << 8)
                    | (data[3] & 255);

            ByteOrder order;
            boolean validMagic = true;

            switch (magic) {

                case 0xD4C3B2A1:
                case 0x4D3CB2A1:
                    order = ByteOrder.LITTLE_ENDIAN;
                    break;

                case 0xA1B2C3D4:
                case 0xA1B23C4D:
                    order = ByteOrder.BIG_ENDIAN;
                    break;

                default:
                    order = ByteOrder.BIG_ENDIAN;
                    validMagic = false;
            }

            if (!validMagic) {
                System.out.println("Unsupported PCAP format.");
                return report;
            }

            ByteBuffer buffer = ByteBuffer.wrap(data);
            buffer.order(order);


            long linkType = Integer.toUnsignedLong(
                    buffer.getInt(20));

            if (linkType != 1) {
                System.out.println(
                        "Only Ethernet PCAP files are supported.");
                return report;
            }

            int position = 24;


            while (position + 16 <= data.length) {

                ByteBuffer header = ByteBuffer.wrap(data);
                header.order(order);

                header.position(position + 8);

                long capturedLength =
                        Integer.toUnsignedLong(header.getInt());

                position += 16;

                if (capturedLength > data.length - position) {
                    System.out.println(
                            "Incomplete packet at end of file.");
                    break;
                }

                int packetLength = (int) capturedLength;

                parsePacket(data, position, packetLength, report);

                position += packetLength;
            }


            ThreatDetector detector = new ThreatDetector();
            detector.detect(report);

        } catch (IOException e) {
            System.out.println("PCAP reading error: " + e.getMessage());
        } catch (Exception e) {
            System.out.println("Analysis error: " + e.getMessage());
        }

        return report;
    }

    private void parsePacket(byte[] data, int offset,
                             int length, ScanReport report) {


        if (length < 14) return;

        int etherType = readShort(data, offset + 12);

        if (etherType != 0x0800) return;

        int ipOffset = offset + 14;

        if (length < 34) return;

        int version = (data[ipOffset] >> 4) & 15;

        if (version != 4) return;

        int ipHeaderLength =
                (data[ipOffset] & 15) * 4;

        if (ipHeaderLength < 20
                || length < 14 + ipHeaderLength) return;

        int totalIPLength = readShort(data, ipOffset + 2);

        if (totalIPLength < ipHeaderLength
                || totalIPLength > length - 14) return;


        int fragment = readShort(data, ipOffset + 6);

        if ((fragment & 0x3FFF) != 0) return;

        String sourceIP = getIP(data, ipOffset + 12);
        String destinationIP = getIP(data, ipOffset + 16);

        int protocolNumber = data[ipOffset + 9] & 255;

        int transportOffset = ipOffset + ipHeaderLength;

        int sourcePort;
        int destinationPort;
        boolean syn = false;
        boolean ack = false;
        String protocol;

        int transportLength = totalIPLength - ipHeaderLength;


        if (protocolNumber == 6) {

            if (transportLength < 20) return;

            if (transportOffset + 20 > offset + length) return;

            sourcePort = readShort(data, transportOffset);
            destinationPort = readShort(data, transportOffset + 2);

            int tcpHeaderLength =
                    ((data[transportOffset + 12] >> 4) & 15) * 4;

            if (tcpHeaderLength < 20
                    || tcpHeaderLength > transportLength) return;

            int flags = data[transportOffset + 13] & 255;

            syn = (flags & 0x02) != 0;
            ack = (flags & 0x10) != 0;

            protocol = "TCP";

            report.tcpPackets++;

        }


        else if (protocolNumber == 17) {

            if (transportLength < 8) return;

            if (transportOffset + 8 > offset + length) return;

            sourcePort = readShort(data, transportOffset);
            destinationPort = readShort(data, transportOffset + 2);

            int udpLength = readShort(data, transportOffset + 4);

            if (udpLength < 8 || udpLength > transportLength) return;

            protocol = "UDP";

            report.udpPackets++;

        } else {
            return;
        }

        PacketInfo packet = new PacketInfo(
                sourceIP, destinationIP,
                sourcePort, destinationPort,
                protocol, syn, ack
        );

        report.packets.add(packet);
        report.totalPackets++;
    }

    private int readShort(byte[] data, int offset) {

        return ((data[offset] & 255) << 8)
                | (data[offset + 1] & 255);
    }

    private String getIP(byte[] data, int offset) {

        return (data[offset] & 255) + "."
                + (data[offset + 1] & 255) + "."
                + (data[offset + 2] & 255) + "."
                + (data[offset + 3] & 255);
    }
}
