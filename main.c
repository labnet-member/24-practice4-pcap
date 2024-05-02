/* 簡単なパケットキャプチャを作ってみよう！ */
#include  <stdio.h>
#include  <string.h>
#include  <unistd.h>
#include  <sys/ioctl.h>
#include  <arpa/inet.h>
#include  <sys/socket.h>
#include  <linux/if.h>
#include  <net/ethernet.h>
#include  <netpacket/packet.h>
#include  <netinet/if_ether.h>
#include  <netinet/ip.h>

#include "util.h"
#include "analyze.h"

/**
 * @brief ソケットの初期化（準備）を行う関数
 * 
 * @param device: パケットを受信したいインターフェースの名前
 * @return int 
 */
int 
init_raw_socket(char *device) 
{
    struct ifreq  ifreq;    // デバイスの情報を格納する構造体
    struct sockaddr_ll  sa; // データリンク層（Ethernet）のアドレスを表現する構造体
    int soc;

    // RAWソケットを作成
    if((soc = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0){
        perror("socket");
        return -1;
    }

    // デバイス情報を取得
    memset(&ifreq, 0, sizeof(struct ifreq));
    strncpy(ifreq.ifr_name, device, sizeof(ifreq.ifr_name) - 1);
    if(ioctl(soc, SIOCGIFINDEX,&ifreq) < 0){
        perror("ioctl");
        close(soc);
        return -1;
    }

    // 取得したデバイス情報を元にデータリンク層の情報を sa 構造体にセット
    sa.sll_family = PF_PACKET;
    sa.sll_protocol = htons(ETH_P_ALL);
    sa.sll_ifindex = ifreq.ifr_ifindex;
    if(bind(soc, (struct sockaddr *)&sa, sizeof(sa)) < 0){
        perror("bind");
        close(soc);
        return -1;
    }

    /* プロミスキャスモード */
    // if(ioctl(soc, SIOCGIFFLAGS, &ifreq) < 0){
    //   perror("ioctl");
    //   close(soc);
    //   return -1;
    // }
    // ifreq.ifr_flags = ifreq.ifr_flags | IFF_PROMISC;
    // if(ioctl(soc, SIOCSIFFLAGS, &ifreq) < 0){
    //   perror("ioctl");
    //   close(soc);
    //   return -1;
    // }
    return soc;
}

/**
 * @brief メイン関数
*/
int 
main(int argc, char *argv[])
{
    int soc, size;
    unsigned char buf[65535];

    if(argc <= 1){
        fprintf(stderr, "%s [device-name]\n", argv[0]);
        return 1;
    }

    if((soc = init_raw_socket(argv[1])) == -1){
        fprintf(stderr, "error: init_raw_socket()");
        return -1;
    }

    while(1) {
        if((size = read(soc, buf, sizeof(buf))) <= 0){
            perror("read");
        }
        else{
            // Ethernetヘッダの解析を行う
            printf("--------------------------------\n");
            analyze_ether(buf, size);
            printf("payload continues...\n");
        }
    }

    close(soc);

    return 0;
}
