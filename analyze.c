#include <stdio.h>
#include <stdint.h>
#include <netinet/in.h> // in_addr
#include <arpa/inet.h>  // inet_ntop() inet_pton()

#include "util.h"
#include "analyze.h"

static int
analyze_ip(unsigned char *data, int size);

/**
 * @brief Etherヘッダフォーマット
 * 
 */
struct ethernet_header {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t type;
} __attribute__ ((__packed__));

/**
 * @brief IPヘッダフォーマット
 * 
 */
struct ip_header {
    uint8_t ihl:4; // 4byte単位
    uint8_t v:4;
    uint8_t tos;
    uint16_t total;
    uint16_t id;
    uint16_t offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t sum;
    struct in_addr src;
    struct in_addr dst;
    uint8_t options[0]; // 可変町のオプションが入る
};

/**
 * @brief IPヘッダの解析を行う
 * 
 * @param data: パケットデータ
 * @param size: パケットサイズ
 * @return int 
 */
static int
analyze_ip(unsigned char *data, int size)
{
    struct ip_header *iphdr;
    char buf[80];

    if (size < sizeof(struct ip_header)) {
        fprintf(stderr, "packet too short\n");
        return -1;
    }

    // キャスト
    iphdr = (struct ip_header *)data;

    // IPヘッダの表示
    fprintf(stderr, "ip_v        : 0x%02x\n", iphdr->v);
    fprintf(stderr, "ip_ihl      : 0x%02x\n", iphdr->ihl);
    fprintf(stderr, "ip_tos      : %u\n", iphdr->tos);
    fprintf(stderr, "ip_total    : 0x%02x\n", ntoh16(iphdr->total));
    fprintf(stderr, "ip_id       : %u\n", ntoh16(iphdr->id));
    fprintf(stderr, "ip_offset   : 0x%04x\n", ntoh16(iphdr->offset));
    fprintf(stderr, "ip_ttl      : %u\n", iphdr->ttl);
    fprintf(stderr, "ip_protocol : %u\n", iphdr->protocol);
    fprintf(stderr, "ip_sum      : 0x%04x\n", ntoh16(iphdr->sum));
    fprintf(stderr, "ip_src      : %s\n", inet_ntop(AF_INET, &iphdr->src, buf, sizeof(buf)));
    fprintf(stderr, "ip_dst      : %s\n", inet_ntop(AF_INET, &iphdr->dst, buf, sizeof(buf)));

    return 0;
}

/**
 * @brief Ethernetヘッダの解析を行う
 * 
 * @param data: フレームデータ
 * @param size: フレームサイズ
 * @return int 
 */
int
analyze_ether(unsigned char *data, int size)
{
    struct ethernet_header *eh;
    char  buf[80];

    // フレームサイズがEthernetヘッダよりも小さい場合はエラー
    if (size < sizeof(struct ethernet_header)) {
        fprintf(stderr, "frame too short\n");
        return -1;
    }

    // キャストしてフレームデータを扱う
    eh = (struct ethernet_header *)data;

    // Ethernetヘッダの情報を出力
    fprintf(stderr, "ether_dhost: %s\n", ether_addr_ntop(eh->dst, buf, sizeof(buf)));
    fprintf(stderr, "ether_shost: %s\n", ether_addr_ntop(eh->src, buf, sizeof(buf)));
    fprintf(stderr, "ether_type : 0x%02X", ntoh16(eh->type));
    // Ethernetヘッダのタイプに応じて上位層の解析関数を呼び出す
    switch(ntoh16(eh->type)){
        case  0x0800:
            fprintf(stderr,"(IP)\n");
            analyze_ip(data + sizeof(struct ethernet_header), size - sizeof(struct ethernet_header));
            break;
        case  0x86DD:
            fprintf(stderr,"(IPv6)\n");
            break;
        case  0x0806:
            fprintf(stderr,"(ARP)\n");
            break;
        default:
            fprintf(stderr,"(Unknown)\n");
            break;
    }

    return 0;
}
