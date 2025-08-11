#define WIN32_LEAN_AND_MEAN

#include <windows.h>

#include <cstdlib>
#include <iostream>
#include <iphlpapi.h>
#include <pcap.h>
#include <string>
#include <winsock.h>
#include <ws2tcpip.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "Packet.lib")
#pragma comment(lib, "wpcap.lib")

#define ETHERTYPE_IP 0x0800

// Function to find the main network device
std::string findMainDevice()
{
    // First, get the routing table
    PMIB_IPFORWARDTABLE pIpForwardTable = nullptr;
    ULONG dwSize = 0;
    DWORD dwStatus = 0;

    // First call to get the size needed for the routing table
    dwStatus = GetIpForwardTable(pIpForwardTable, &dwSize, FALSE);
    if (dwStatus == ERROR_INSUFFICIENT_BUFFER)
    {
        pIpForwardTable = (PMIB_IPFORWARDTABLE) new BYTE[dwSize];
    }
    else
    {
        std::cerr << "Failed to get routing table size." << std::endl;
        return "";
    }

    // Second call to get the actual routing table
    dwStatus = GetIpForwardTable(pIpForwardTable, &dwSize, FALSE);
    if (dwStatus != NO_ERROR)
    {
        std::cerr << "Failed to get routing table." << std::endl;
        if (pIpForwardTable)
        {
            delete[] pIpForwardTable;
        }
        return "";
    }

    DWORD defaultRouteInterfaceIndex = 0;

    // Search for the default route (Destination == 0.0.0.0)
    for (DWORD i = 0; i < pIpForwardTable->dwNumEntries; i++)
    {
        if (pIpForwardTable->table[i].dwForwardDest == 0)
        {
            defaultRouteInterfaceIndex = pIpForwardTable->table[i].dwForwardIfIndex;
            break;
        }
    }

    delete[] pIpForwardTable; // Free memory

    if (defaultRouteInterfaceIndex == 0)
    {
        std::cerr << "Failed to find default gateway." << std::endl;
        return "";
    }

    // Now get the interface GUID by its index
    NET_LUID interfaceLuid;
    if (ConvertInterfaceIndexToLuid(defaultRouteInterfaceIndex, &interfaceLuid) != NO_ERROR)
    {
        return "";
    }
    GUID interfaceGuid;
    if (ConvertInterfaceLuidToGuid(&interfaceLuid, &interfaceGuid) != NO_ERROR)
    {
        return "";
    }

    char guidString[40];
    sprintf_s(guidString,
              sizeof(guidString),
              "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
              interfaceGuid.Data1,
              interfaceGuid.Data2,
              interfaceGuid.Data3,
              interfaceGuid.Data4[0],
              interfaceGuid.Data4[1],
              interfaceGuid.Data4[2],
              interfaceGuid.Data4[3],
              interfaceGuid.Data4[4],
              interfaceGuid.Data4[5],
              interfaceGuid.Data4[6],
              interfaceGuid.Data4[7]);

    // Now search for an Npcap device with the same GUID
    pcap_if_t *alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];
    if (pcap_findalldevs(&alldevs, errbuf) == -1)
    {
        return "";
    }

    std::string resultDeviceName = "";
    for (pcap_if_t *d = alldevs; d; d = d->next)
    {
        // Npcap device name is in the format \Device\NPF_{GUID}
        std::string deviceName(d->name);
        if (deviceName.find(guidString) != std::string::npos)
        {
            resultDeviceName = deviceName;
            break;
        }
    }

    pcap_freealldevs(alldevs);
    return resultDeviceName;
}

// Ethernet header (14 bytes)
struct ether_header
{
    u_char ether_dhost[6]; // Destination MAC address
    u_char ether_shost[6]; // Source MAC address
    u_short ether_type;    // Protocol type (IP, ARP, etc.)
};

// IP header (IPv4)
struct ip_header
{
    u_char ip_vhl;         // Version (4 bits) + Header length (4 bits)
    u_char ip_tos;         // Type of service
    u_short ip_len;        // Total packet length
    u_short ip_id;         // ID
    u_short ip_off;        // Flags and fragment offset
    u_char ip_ttl;         // Time To Live
    u_char ip_p;           // Protocol (TCP, UDP, ICMP)
    u_short ip_sum;        // Header checksum
    struct in_addr ip_src; // Source IP address
    struct in_addr ip_dst; // Destination IP address
};
#define IP_HL(ip) (((ip)->ip_vhl) & 0x0f) // Macro to get IP header length

// TCP header
struct tcp_header
{
    u_short th_sport;                             // Source port
    u_short th_dport;                             // Destination port
    u_int th_seq;                                 // Sequence number
    u_int th_ack;                                 // Acknowledgment number
    u_char th_offx2;                              // Header length and reserved bits
#define TH_OFF(th) (((th)->th_offx2 & 0xf0) >> 4) // Macro to get TCP header length
    u_char th_flags;                              // Flags (SYN, ACK, FIN...)
    u_short th_win;                               // Window size
    u_short th_sum;                               // Checksum
    u_short th_urp;                               // Urgent pointer
};

// function to print payload
void printPayload(const u_char *payload, int len)
{
    if (len <= 0)
    {
        return;
    }

    std::string payloadStr(reinterpret_cast<const char*>(payload), len);
    std::cout << "\n--- Payload ---\n" << payloadStr << "\n-----------------\n" << std::endl;
}

void packetHandler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    printf("Packet captured!\n");

    const struct ether_header *ethH;
    const struct ip_header *ipH;
    const struct tcp_header *tcpH;
    const u_char *payload;

    int sizeIp;
    int sizeTcp;
    int sizePayload;


    // 1. Get Ethernet header
    ethH = (struct ether_header *) (packet);

    if (ntohs(ethH->ether_type) != ETHERTYPE_IP)
    {
        // std::cout << "This is not an IP packet. Skipping.\n";
        return;
    }

    // 2. Get IP header
    ipH = (struct ip_header *) (packet + sizeof(struct ether_header));
    sizeIp = IP_HL(ipH) * 4;
    if (sizeIp < 20)
    {
        // std::cout << "Invalid IP header length: " << sizeIp << " bytes. Skipping.\n";
        return;
    }

    if (ipH->ip_p != IPPROTO_TCP)
    {
        // std::cout << "Protocol: not TCP. Payload parsing not implemented.\n";
        return;
    }

    // 3. Get TCP header
    tcpH = (struct tcp_header *) (packet + sizeof(struct ether_header) + sizeIp);
    sizeTcp = TH_OFF(tcpH) * 4;
    if (sizeTcp < 20)
    {
        // std::cout << "Invalid TCP header length: " << sizeTcp << " bytes. Skipping.\n";
        return;
    }

    u_short srcPort = ntohs(tcpH->th_sport);
    u_short dstPort = ntohs(tcpH->th_dport);

    // 4. EXTRACT PAYLOAD

    // Pointer to the beginning of the payload
    payload = (u_char *) (packet + sizeof(struct ether_header) + sizeIp + sizeTcp);

    // Payload size
    // Total IP packet length (from IP header) minus IP and TCP header lengths
    sizePayload = ntohs(ipH->ip_len) - (sizeIp + sizeTcp);

    // Print payload if it exists
    if (sizePayload > 0)
    {
        std::cout << "--------------------------------------\n";
        std::cout << "From: " << inet_ntoa(ipH->ip_src);
        std::cout << "  |  To: " << inet_ntoa(ipH->ip_dst) << std::endl;
        std::cout << "Source port: " << srcPort;
        std::cout << "  |  Destination port: " << dstPort << std::endl;

        if (dstPort == 80 || srcPort == 80)
        {
            std::cout << "Protocol: HTTP" << std::endl;
            printPayload(payload, sizePayload);
        }
        else if (dstPort == 443 || srcPort == 443)
        {
            std::cout << "Protocol: HTTPS (encrypted)" << std::endl;
        }
        else
        {
            printPayload(payload, sizePayload);
        }
    }
    else
    {
        // std::cout << "Payload is empty.\n";
    }
}

int main(int argc, char *argv[])
{
    char errbuf[PCAP_ERRBUF_SIZE];

    std::cout << "Automatically searching for the main network device..." << std::endl;
    std::string deviceName = findMainDevice();

    if (deviceName.empty())
    {
        std::cerr << "Failed to find the main device. Check your internet connection." << std::endl;
        return 1;
    }

    std::cout << "Found device: " << deviceName << std::endl;

    pcap_t *handle = pcap_open_live(deviceName.c_str(), 65536, 1, 1000, errbuf);
    if (handle == NULL)
    {
        std::cerr << "Failed to open device " << deviceName << ": " << errbuf << std::endl;
        return 1;
    }

    struct bpf_program fp;
    char filter_exp[] = "tcp port 80 or tcp port 443";
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1)
    {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        pcap_close(handle);
        return 2;
    }

    if (pcap_setfilter(handle, &fp) == -1)
    {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        pcap_close(handle);
        return 2;
    }

    printf("\nListening on %s...\n", deviceName.c_str());

    pcap_loop(handle, 0, packetHandler, NULL);

    pcap_close(handle);

    return 0;
}