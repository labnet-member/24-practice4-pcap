#ifndef UTIL_H
#define UTIL_H

extern void
hexdump(FILE *fp, const void *data, size_t size);
extern char *
ether_addr_ntop(const uint8_t *n, char *p, size_t size);

extern uint16_t
hton16(uint16_t h);
extern uint16_t
ntoh16(uint16_t n);
extern uint32_t
hton32(uint32_t h);
extern uint32_t
ntoh32(uint32_t n);

#endif