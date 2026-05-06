#include <iostream>
#include <string>
#include <winsock2.h>     // Winsock2库
#include <ws2tcpip.h>     // TCP/IP协议相关函数
#include <ctime>
#include <vector>
#include <algorithm>
#include <iomanip>
#include <cstring> 
#include <numeric>

#pragma comment(lib, "ws2_32.lib") // 链接Winsock2库

// ICMP报文类型定义
#define ICMP_ECHO_REQUEST 8  // 回送请求
#define ICMP_ECHO_REPLY   0  // 回复

// 默认参数
#define DEFAULT_PACKET_SIZE 32  // 默认ICMP包大小（字节）
#define DEFAULT_SEND_COUNT  4   // 默认发送次数
#define DEFAULT_TIMEOUT   1000  // 接收超时时间（毫秒）

// ICMP首部结构
typedef struct {
    BYTE type;        // 报文类型（8=Echo请求，0=Echo回复）
    BYTE code;        // 子类型（Echo请求/回复均为0，无子类型）
    USHORT checksum;  // 16位校验和
    USHORT id;        // 不同进程标识符
    USHORT sequence;  // 统一进程序列号
} ICMP_HEADER, * PICMP_HEADER;

// IP首部结构
typedef struct {
    BYTE  ver_ihl;     // 版本（4位）+ 首部长度（4位）
    BYTE  tos;         // 服务类型
    USHORT total_len;  // IP包总长度
    USHORT id;         // 标识符
    USHORT flags_fo;   // 标志位 + 片偏移
    BYTE  ttl;         // 生存时间
    BYTE  proto;       // 上层协议（ICMP=1）
    USHORT checksum;   // IP首部校验和
    ULONG srcIP;       // 源IP地址
    ULONG destIP;      // 目标IP
} IP_HEADER, * PIP_HEADER;

// 计算ICMP校验和

USHORT CalcChecksum(USHORT* buffer, int size) {
    unsigned long checksum = 0;

    // 按16位（2字节）累加
    while (size > 1) {
        checksum += *buffer++;
        size -= sizeof(USHORT);
    }

    // 处理奇数长度的剩余字节
    if (size == 1) {
        checksum += *(UCHAR*)buffer;
    }

    // 高16位加到低16位
    checksum = (checksum >> 16) + (checksum & 0xFFFF);
    checksum += (checksum >> 16); // 进位回加

    return (USHORT)(~checksum); // 取反得到校验和
}


// 构造ICMP Echo请求报文，填充ICMP数据，达到默认的32字节
void FillICMPData(char* icmp_data, int datasize) {
    if (datasize < sizeof(ICMP_HEADER)) 
        return; // 防止数据过小

    PICMP_HEADER icmp_hdr = (PICMP_HEADER)icmp_data;
    icmp_hdr->type = ICMP_ECHO_REQUEST;
    icmp_hdr->code = 0;
    icmp_hdr->checksum = 0;
    icmp_hdr->id = (USHORT)GetCurrentProcessId(); // 用进程ID作为标识符
    icmp_hdr->sequence = 0; // 序列号在发送时递增

    // 填充数据部分
    char* data_part = icmp_data + sizeof(ICMP_HEADER);
    int data_len = datasize - sizeof(ICMP_HEADER);
    for (int i = 0; i < data_len; i++) {
        data_part[i] = 'A' + (i % 26); // 用字母循环填充（A-Z）
    }

    // 计算校验和（必须最后计算，因为数据已填充）
    icmp_hdr->checksum = CalcChecksum((USHORT*)icmp_data, datasize);
}


// 解析命令行参数
bool ParseCommandLine(int argc, char* argv[], std::string& destIP, int& packetSize, int& sendCount) {
    if (argc < 2) {
        std::cout << "用法: " << argv[0] << " <目标地址> [-l <包大小>] [-n <发送次数>]" << std::endl;
        std::cout << "示例: " << argv[0] << " ali.com -l 64 -n 5" << std::endl;
        return false;
    }

    // 第一个参数是目标地址（域名/IP）
    destIP = argv[1];
    packetSize = DEFAULT_PACKET_SIZE;
    sendCount = DEFAULT_SEND_COUNT;

    // 解析可选参数
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) {
            packetSize = atoi(argv[i + 1]);
            if (packetSize < 8 || packetSize > 1024) { // 限制包大小
                std::cout << "错误：包大小必须在8~1024字节之间" << std::endl;
                return false;
            }
            i++; // 跳过下一个参数（值）
        }
        else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            sendCount = atoi(argv[i + 1]);
            if (sendCount <= 0) {
                std::cout << "错误：发送次数必须大于0" << std::endl;
                return false;
            }
            i++; // 跳过下一个参数（值）
        }
    }

    return true;
}


int main(int argc, char* argv[]) {
    // 1. 解析命令行参数
    std::string destIP;

    int packetSize = DEFAULT_PACKET_SIZE;
    int sendCount = DEFAULT_SEND_COUNT;

    if (!ParseCommandLine(argc, argv, destIP, packetSize, sendCount)) {
        return 1;
    }

    // 2. 初始化Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup失败：" << WSAGetLastError() << std::endl;
        return 1;
    }

    // 3. 解析目标地址（域名→IP）
    struct addrinfo hints = { 0 }, * result = nullptr;
    hints.ai_family = AF_UNSPEC; // 支持IPv4/IPv6
    hints.ai_socktype = SOCK_RAW;
    hints.ai_protocol = IPPROTO_ICMP;

    int res = getaddrinfo(destIP.c_str(), nullptr, &hints, &result);
    if (res != 0) {
        std::cerr << "解析地址失败：" << gai_strerror(res) << std::endl;
        WSACleanup();
        return 1;
    }

    // 4. 创建原始套接字
    SOCKET sock = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (sock == INVALID_SOCKET) {
        std::cerr << "创建套接字失败：" << WSAGetLastError() << std::endl;
        freeaddrinfo(result);
        WSACleanup();
        return 1;
    }

    // 5. 设置接收超时
    int timeout = DEFAULT_TIMEOUT;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout)) == SOCKET_ERROR) {
        std::cerr << "设置超时失败：" << WSAGetLastError() << std::endl;
        closesocket(sock);
        freeaddrinfo(result);
        WSACleanup();
        return 1;
    }

    // 6. 准备ICMP请求数据
    char* icmp_data = new char[packetSize];
    ZeroMemory(icmp_data, packetSize);
    FillICMPData(icmp_data, packetSize);

    // 7. 提取目标IP字符串
    std::string targetIP;
    if (result->ai_family == AF_INET) { // IPv4
        sockaddr_in* addr = (sockaddr_in*)result->ai_addr;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr->sin_addr, ip, INET_ADDRSTRLEN);
        targetIP = ip;
    }
    else if (result->ai_family == AF_INET6) { // IPv6
        sockaddr_in6* addr = (sockaddr_in6*)result->ai_addr;
        char ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &addr->sin6_addr, ip, INET6_ADDRSTRLEN);
        targetIP = ip;
    }

    // 8. 输出Ping标题
    std::cout << "正在 Ping " << destIP << " [" << targetIP << "] 具有 " << packetSize << " 字节的数据:" << std::endl;

    // 9. 统计变量
    int sentPackets = 0;
    int receivedPackets = 0;
    std::vector<int> rttList; // 存储往返时间（RTT）

    // 10. 发送&接收循环
    for (int i = 0; i < sendCount; i++) {
        // 更新序列号和校验和
        PICMP_HEADER icmp_hdr = (PICMP_HEADER)icmp_data;
        icmp_hdr->sequence = (USHORT)i;
        icmp_hdr->checksum = 0;
        icmp_hdr->checksum = CalcChecksum((USHORT*)icmp_data, packetSize);

        // 记录发送时间
        clock_t sendTime = clock();

        // 发送ICMP请求
        int sendResult = sendto(
            sock,
            icmp_data,
            packetSize,
            0,
            result->ai_addr,
            (int)result->ai_addrlen
        );

        if (sendResult == SOCKET_ERROR) {
            std::cerr << "发送失败（序列号" << i << "）：" << WSAGetLastError() << std::endl;
            continue;
        }
        sentPackets++;

        // 接收回复
        char recvBuf[1500] = { 0 }; // MTU=1500，足够容纳IP+ICMP
        sockaddr_in fromAddr = { 0 };
        int fromLen = sizeof(fromAddr);

        int recvResult = recvfrom(
            sock,
            recvBuf,
            sizeof(recvBuf),
            0,
            (sockaddr*)&fromAddr,
            &fromLen
        );

        if (recvResult == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAETIMEDOUT) {
                std::cout << "请求超时（序列号" << i << "）..." << std::endl;
            }
            else {
                std::cerr << "接收失败（序列号" << i << "）：" << WSAGetLastError() << std::endl;
            }
            continue;
        }                   

        // 计算RTT（毫秒）        
        clock_t recvTime = clock();
        int rtt = (int)((recvTime - sendTime) * 1000 / CLOCKS_PER_SEC);
        rttList.push_back(rtt);
        receivedPackets++;

        // 解析IP首部（获取TTL）
        IP_HEADER* ipHdr = (IP_HEADER*)recvBuf;
        // 解析ICMP回复（跳过IP首部）
        PICMP_HEADER recvIcmp = (PICMP_HEADER)(recvBuf + (ipHdr->ver_ihl & 0x0F) * 4);

        // 验证回复是否属于当前请求（匹配ID和序列号）
        if (recvIcmp->type == ICMP_ECHO_REPLY &&
            recvIcmp->id == icmp_hdr->id &&                                                                                                                                                                                                                                 
            recvIcmp->sequence == icmp_hdr->sequence) {

            char srcIP[INET6_ADDRSTRLEN];
            if (result->ai_family == AF_INET) {
                inet_ntop(AF_INET, &fromAddr.sin_addr, srcIP, INET_ADDRSTRLEN);
            }
            else {
                inet_ntop(AF_INET6, &((sockaddr_in6*)&fromAddr)->sin6_addr, srcIP, INET6_ADDRSTRLEN);
            }

            std::cout << "来自 " << srcIP << " 的回复: 时间=" << rtt << "ms, TTL=" << (int)ipHdr->ttl << std::endl;
        }
        // 每次发送后等待1秒
        if (i < sendCount - 1) { // 最后一次发送不需要等待
            Sleep(1000);
        }
    }

    // 11. 输出统计信息
    std::cout <<  "\n本程序系丁俊泽制作\n" << targetIP << " 的Ping统计信息:" << std::endl;
        std::cout << "    数据包: 已发送=" << sentPackets << ", 已接收=" << receivedPackets
        << ", 丢失=" << (sentPackets - receivedPackets)
        << " (" << (sentPackets == 0 ? 0 : (sentPackets - receivedPackets) * 100 / sentPackets) << "%)" << std::endl;

    if (receivedPackets > 0) {
        int minRTT = *std::min_element(rttList.begin(), rttList.end());
        int maxRTT = *std::max_element(rttList.begin(), rttList.end());
        int avgRTT = std::accumulate(rttList.begin(), rttList.end(), 0) / receivedPackets;

        std::cout << "往返时间（毫秒）:" << std::endl;
        std::cout << "    最短=" << minRTT << ", 最长=" << maxRTT << ", 平均=" << avgRTT << std::endl;
    }

    // 12. 清理资源
    delete[] icmp_data;
    closesocket(sock);
    freeaddrinfo(result);
    WSACleanup();

    system("pause"); 
    return 0;
}