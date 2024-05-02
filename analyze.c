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
    /**
     * 
     * TODO: IPヘッダのフォーマットを書いてみよう！
     * 
     */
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
    printf("called analyze_ip()\n");
    /**
     * 
     * TODO: IPヘッダを解析する関数を書いてみよう！
     * 
     */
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