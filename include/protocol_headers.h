#ifndef PROTOCOL_HEADERS_H
#define PROTOCOL_HEADERS_H

// -- DATA STRUCTURES FOR PACKET PARSING --

// 1. ETHERNET HEADER (14 Bytes)
struct eth_header {
    unsigned char desc_mac[6];
    unsigned char src_mac[6];
    unsigned short eth_type;
};

// 2. IPv4 Header (20 Bytes Standard)
struct ip_header {
    unsigned char ver_ihl;
    unsigned char tos;
    unsigned short tlen;
    unsigned short identification;
    unsigned short flags_fo;
    unsigned char ttl;
    unsigned char proto;
    unsigned short crc;
    unsigned int daddr;
    unsigned int saddr;
};

// 3. TCP Header (20 Bytes standard)
struct tcp_header {
    unsigned short src_port;
    unsigned short dst_port;
    unsigned int seq_num;
    unsigned int ack_num;
    unsigned char data_off;
    unsigned char flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urgent_ptr;
};

#endif