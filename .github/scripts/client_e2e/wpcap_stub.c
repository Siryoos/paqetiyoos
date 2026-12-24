// A stand-in for Npcap's wpcap.dll, for tests on machines where Npcap may not be installed (its free licence allows no
// unattended installation). It lets the unmodified paqet.exe run: every frame that the program builds is handed over, whole,
// to whoever captures the frame's TCP destination port on this machine, through UDP on 127.0.0.0/8. What it does NOT show: the
// real driver, the network card, the Windows firewall, or anything about the frames once they leave the machine.
//
// gcc -shared -O2 -o wpcap.dll wpcap_stub.c -lws2_32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define API __declspec(dllexport)
struct hdr { struct { int sec, usec; } ts; unsigned caplen, len; }; // pcap_pkthdr on Windows, where long has 32 bits
struct prog { unsigned len; void *insns; };                         // bpf_program; len carries the port here
typedef struct { SOCKET s; int timeout_ms, snap; struct hdr h; unsigned char buf[65536]; char err[256]; } pcap_t;

BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) { WSADATA w; if (why == DLL_PROCESS_ATTACH) WSAStartup(0x202, &w); return TRUE; }

// TCP port hi*256+lo lives at 127.hi.lo.1:20000. A UDP port of the same number could be one that Windows has reserved.
static struct sockaddr_in at(int port) {
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons(20000); a.sin_addr.s_addr = htonl(0x7f000001u | (unsigned)port << 8);
  return a;
}
API pcap_t *pcap_create(const char *dev, char *err) {
  if (strncmp(dev, "\\Device\\NPF_{", 13)) { strcpy(err, "not a capture device name"); return NULL; }
  pcap_t *p = calloc(1, sizeof *p);
  p->s = socket(AF_INET, SOCK_DGRAM, 0);
  int n = 4 << 20; setsockopt(p->s, SOL_SOCKET, SO_RCVBUF, (char *)&n, sizeof n);
  DWORD off = 0, got; // SIO_UDP_CONNRESET: a frame to nobody must not fail the next receive
  WSAIoctl(p->s, _WSAIOW(IOC_VENDOR, 12), &off, sizeof off, NULL, 0, &got, NULL, NULL);
  return p;
}
API int pcap_set_snaplen(pcap_t *p, int n) { p->snap = n; return 0; }
API int pcap_set_promisc(pcap_t *p, int n) { return 0; }
API int pcap_set_timeout(pcap_t *p, int ms) { p->timeout_ms = ms; return 0; }
API int pcap_set_buffer_size(pcap_t *p, int n) { return 0; }
API int pcap_set_immediate_mode(pcap_t *p, int n) { return 0; }
API int pcap_activate(pcap_t *p) {
  DWORD ms = p->timeout_ms > 0 ? p->timeout_ms : 100;
  setsockopt(p->s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
  return 0;
}
API int pcap_compile(pcap_t *p, struct prog *f, const char *s, int opt, unsigned mask) {
  int port = 0;
  if (sscanf(s, "tcp and dst port %d", &port) != 1 && strcmp(s, "less 0")) { strcpy(p->err, "the test stub does not know this filter"); return -1; }
  f->len = port; f->insns = NULL;
  return 0;
}
API int pcap_setfilter(pcap_t *p, struct prog *f) {
  if (!f->len) return 0;
  struct sockaddr_in a = at(f->len);
  if (bind(p->s, (struct sockaddr *)&a, sizeof a)) { sprintf(p->err, "stub: port %u is taken (%d)", f->len, WSAGetLastError()); return -1; }
  return 0;
}
API void pcap_freecode(struct prog *f) {}
API int pcap_sendpacket(pcap_t *p, const unsigned char *b, int n) {
  // Ethernet, then IPv4 or IPv6 without extension headers, then TCP
  int ip = 14, tcp;
  if (n < 54) goto bad;
  if (b[12] == 8 && b[13] == 0 && b[ip + 9] == 6) tcp = ip + (b[ip] & 15) * 4;
  else if (b[12] == 0x86 && b[13] == 0xdd && b[ip + 6] == 6) tcp = ip + 40;
  else goto bad;
  if (tcp + 20 > n) goto bad;
  struct sockaddr_in a = at(b[tcp + 2] << 8 | b[tcp + 3]);
  sendto(p->s, (const char *)b, n, 0, (struct sockaddr *)&a, sizeof a);
  return 0;
bad:
  strcpy(p->err, "stub: not a TCP frame");
  return -1;
}
API int pcap_next_ex(pcap_t *p, struct hdr **h, const unsigned char **data) {
  int n = recv(p->s, (char *)p->buf, sizeof p->buf, 0);
  if (n < 0) {
    if (WSAGetLastError() == WSAETIMEDOUT) return 0;
    sprintf(p->err, "stub: receive failed (%d)", WSAGetLastError());
    return -1;
  }
  p->h.caplen = p->h.len = n; *h = &p->h; *data = p->buf;
  return 1;
}
API void pcap_close(pcap_t *p) { closesocket(p->s); free(p); }
API void pcap_breakloop(pcap_t *p) {}
API char *pcap_geterr(pcap_t *p) { return p->err; }
API const char *pcap_strerror(int e) { return "error"; }
API const char *pcap_statustostr(int e) { return "error"; }
API const char *pcap_lib_version(void) { return "paqet test stub, not Npcap"; }
API int pcap_datalink(pcap_t *p) { return 1; } // Ethernet
API int pcap_snapshot(pcap_t *p) { return p->snap; }
API int pcap_setdirection(pcap_t *p, int d) { return -1; }

// gopacket refuses to load a library without these; the client never calls them.
#define UNUSED(name) API int name(void) { return -1; }
UNUSED(pcap_open_live) UNUSED(pcap_open_offline) UNUSED(pcap_stats) UNUSED(pcap_lookupnet) UNUSED(pcap_offline_filter)
UNUSED(pcap_list_datalinks) UNUSED(pcap_free_datalinks) UNUSED(pcap_datalink_val_to_name) UNUSED(pcap_datalink_val_to_description)
UNUSED(pcap_open_dead) UNUSED(pcap_set_datalink) UNUSED(pcap_datalink_name_to_val) UNUSED(pcap_freealldevs) UNUSED(pcap_findalldevs)
UNUSED(pcap_hopen_offline)
