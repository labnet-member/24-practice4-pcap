# 24-practice4-pcap
## Usage
```
$ make
$ sudo ./pcap [device name]
--------------------------------
ether_dhost: 1c:df:0f:1d:a7:42
ether_shost: 52:54:00:60:03:a9
ether_type : 0x800(IP)
ip_v        : 0x04
ip_ihl      : 0x05
ip_tos      : 16
ip_total    : 0x130
ip_id       : 53100
ip_offset   : 0x4000
ip_ttl      : 64
ip_protocol : 6
ip_sum      : 0xe8f4
ip_src      : 192.168.0.4
ip_dst      : 192.168.0.2
payload continues...
--------------------------------
ether_dhost: 1c:df:0f:1d:a7:42
ether_shost: 52:54:00:60:03:a9
ether_type : 0x800(IP)
ip_v        : 0x04
ip_ihl      : 0x05
ip_tos      : 16
ip_total    : 0x148
ip_id       : 53102
ip_offset   : 0x4000
ip_ttl      : 64
ip_protocol : 6
ip_sum      : 0xe8da
ip_src      : 192.168.0.4
ip_dst      : 192.168.0.2
payload continues...
...
```
