#ifndef DSVPN_L3_H
#define DSVPN_L3_H

#include <stddef.h>
#include <stdint.h>

typedef struct DSVPNL3Tunnel DSVPNL3Tunnel;

typedef enum {
    DSVPN_L3_DONE = 0,
    DSVPN_L3_ERR = 1,
    DSVPN_L3_WRITE_TO_NETWORK = 2,
    DSVPN_L3_WRITE_TO_TUNNEL_V4 = 3,
    DSVPN_L3_WRITE_TO_TUNNEL_V6 = 4
} DSVPNL3Action;

typedef struct {
    DSVPNL3Action action;
    size_t len;
} DSVPNL3Result;

DSVPNL3Tunnel * _Nullable dsvpn_l3_new(
    const uint8_t * _Nonnull private_key_32,
    const uint8_t * _Nonnull peer_public_key_32,
    uint16_t keepalive_secs,
    uint32_t index,
    uint8_t reserved0,
    uint8_t reserved1,
    uint8_t reserved2
);

void dsvpn_l3_free(DSVPNL3Tunnel * _Nullable tunnel);

DSVPNL3Result dsvpn_l3_encapsulate(
    DSVPNL3Tunnel * _Nullable tunnel,
    const uint8_t * _Nullable src,
    size_t src_len,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

DSVPNL3Result dsvpn_l3_decapsulate(
    DSVPNL3Tunnel * _Nullable tunnel,
    const uint8_t * _Nullable src,
    size_t src_len,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

DSVPNL3Result dsvpn_l3_tick(
    DSVPNL3Tunnel * _Nullable tunnel,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

DSVPNL3Result dsvpn_l3_force_handshake(
    DSVPNL3Tunnel * _Nullable tunnel,
    uint8_t * _Nullable dst,
    size_t dst_cap
);

#endif
