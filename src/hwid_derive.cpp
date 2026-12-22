// language: C++17, target: Windows 11 x86, MSVC
// *Self-contained SHA-256 (RFC 6234). No bcrypt.dll — so we don't trigger a DLL load from DllMain.*
#include "hwid_derive.h"
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdint>

namespace {

struct sha256_ctx {
    uint32_t h[8];
    uint8_t  buf[64];
    uint64_t bits;
    size_t   len;
};

constexpr uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

void sha256_init(sha256_ctx& c) {
    c.h[0] = 0x6a09e667; c.h[1] = 0xbb67ae85; c.h[2] = 0x3c6ef372; c.h[3] = 0xa54ff53a;
    c.h[4] = 0x510e527f; c.h[5] = 0x9b05688c; c.h[6] = 0x1f83d9ab; c.h[7] = 0x5be0cd19;
    c.bits = 0; c.len = 0;
}

void sha256_compress(sha256_ctx& c, const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)p[i*4]   << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8)  |  (uint32_t)p[i*4+3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19)  ^ (w[i-2]  >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c.h[0],b=c.h[1],cc=c.h[2],d=c.h[3],e=c.h[4],f=c.h[5],g=c.h[6],h=c.h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c.h[0]+=a; c.h[1]+=b; c.h[2]+=cc; c.h[3]+=d; c.h[4]+=e; c.h[5]+=f; c.h[6]+=g; c.h[7]+=h;
}

void sha256_update(sha256_ctx& c, const void* data, size_t n) {
    const uint8_t* p = (const uint8_t*)data;
    c.bits += (uint64_t)n * 8;
    while (n) {
        size_t take = 64 - c.len;
        if (take > n) take = n;
        memcpy(c.buf + c.len, p, take);
        c.len += take; p += take; n -= take;
        if (c.len == 64) { sha256_compress(c, c.buf); c.len = 0; }
    }
}

void sha256_final(sha256_ctx& c, uint8_t out[32]) {
    c.buf[c.len++] = 0x80;
    if (c.len > 56) { while (c.len < 64) c.buf[c.len++] = 0; sha256_compress(c, c.buf); c.len = 0; }
    while (c.len < 56) c.buf[c.len++] = 0;
    for (int i = 7; i >= 0; --i) c.buf[c.len++] = (uint8_t)(c.bits >> (i*8));
    sha256_compress(c, c.buf);
    for (int i = 0; i < 8; ++i) {
        out[i*4]   = (uint8_t)(c.h[i] >> 24);
        out[i*4+1] = (uint8_t)(c.h[i] >> 16);
        out[i*4+2] = (uint8_t)(c.h[i] >> 8);
        out[i*4+3] = (uint8_t)(c.h[i]);
    }
}

void sha256(const void* d, size_t n, uint8_t out[32]) {
    sha256_ctx c; sha256_init(c); sha256_update(c, d, n); sha256_final(c, out);
}

void sha256_domain(const char* seed, size_t slen, const char* domain, uint8_t out[32]) {
    sha256_ctx c; sha256_init(c);
    sha256_update(c, seed, slen);
    uint8_t sep = '|'; sha256_update(c, &sep, 1);
    sha256_update(c, domain, strlen(domain));
    sha256_final(c, out);
}

void bytes_to_hex(const uint8_t* b, size_t n, char* out) {
    static const char* hx = "0123456789ABCDEF";
    for (size_t i = 0; i < n; ++i) {
        out[i*2]   = hx[b[i] >> 4];
        out[i*2+1] = hx[b[i] & 0xF];
    }
    out[n*2] = 0;
}

} // anon

void derive_hwid_profile(const std::string& seed_s, hwid_profile& out) {
    const char* seed = seed_s.c_str();
    size_t slen = seed_s.size();
    uint8_t d[32];

    sha256_domain(seed, slen, "volume-c", d);
    out.volume_serial_c = *(uint32_t*)d;
    if (out.volume_serial_c == 0) out.volume_serial_c = 0xDEADBEEF;

    sha256_domain(seed, slen, "mac-primary", d);
    memcpy(out.mac_primary, d, 6);
    out.mac_primary[0] = (out.mac_primary[0] & 0xFC) | 0x02;

    sha256_domain(seed, slen, "machine-guid", d);
    d[6] = (d[6] & 0x0F) | 0x40;
    d[8] = (d[8] & 0x3F) | 0x80;
    sprintf_s(out.machine_guid, sizeof(out.machine_guid),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        d[0],d[1],d[2],d[3], d[4],d[5], d[6],d[7], d[8],d[9],
        d[10],d[11],d[12],d[13],d[14],d[15]);

    sha256_domain(seed, slen, "hwprofile-guid", d);
    d[6] = (d[6] & 0x0F) | 0x40;
    d[8] = (d[8] & 0x3F) | 0x80;
    sprintf_s(out.hwprofile_guid, sizeof(out.hwprofile_guid),
        "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        d[0],d[1],d[2],d[3], d[4],d[5], d[6],d[7], d[8],d[9],
        d[10],d[11],d[12],d[13],d[14],d[15]);

    sha256_domain(seed, slen, "computer-name", d);
    strcpy_s(out.computer_name, "DESKTOP-");
    static const char* alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < 7; ++i) out.computer_name[8+i] = alph[d[i] % 36];
    out.computer_name[15] = 0;

    sha256_domain(seed, slen, "product-id", d);
    char tmp[32];
    sprintf_s(tmp, "%05u-%05u-%05u-%05u",
        (*(uint32_t*)(d+0))  % 100000u,
        (*(uint32_t*)(d+4))  % 100000u,
        (*(uint32_t*)(d+8))  % 100000u,
        (*(uint32_t*)(d+12)) % 100000u);
    strcpy_s(out.product_id, tmp);

    sha256_domain(seed, slen, "baseboard-serial", d);
    bytes_to_hex(d, 8, out.baseboard_serial);

    sha256_domain(seed, slen, "bios-serial", d);
    bytes_to_hex(d, 4, out.bios_serial);

    sha256_domain(seed, slen, "system-uuid", d);
    d[6] = (d[6] & 0x0F) | 0x40;
    d[8] = (d[8] & 0x3F) | 0x80;
    memcpy(out.system_uuid, d, 16);

    sha256_domain(seed, slen, "disk-serial", d);
    bytes_to_hex(d, 10, out.disk_serial);

    sha256_domain(seed, slen, "processor-id", d);
    bytes_to_hex(d, 8, out.processor_id);
}
