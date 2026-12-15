# UDP-SI

Pure network-based UDP packet interceptor and modifier. It operates entirely at the network layer without touching process memory.

> **Note:** This only works for some weapons. I don't have time to upgrade it—feel free to do it yourself. If I have time, I will.

## Credits

- **Insane** — my friend ( dc - cool.insane ) who developed this with me.` 

## Architecture

- **`main.cpp` & `ui/`**: DirectX 11 + Dear ImGui interface and shared state (`shared.h`).
- **`windivert/`**: Kernel-level TCP/UDP packet capture and re-injection.
- **`protocol/`**: Session key extraction from TCP streams, TEA-CBC + XOR/permutation crypto, LEB128 encoding, and weapon/collider packet generation.
- **`tunnel/`**: In-flight UDP packet decryption, modification, re-encryption, and IP/UDP checksum recalculation.

## How It Works

### 1. Packet Capture & Filtering
`windivert/windivert.c` opens a WinDivert handle filtering TCP and UDP traffic on game port ranges (`7000–7100`, `10000–10500`, `39000–40000`):

```c
if (ip_proto == 6) {
    session_tracker_feed_tcp(ec->ctx, tcp_payload, (size_t)tcp_payload_len);
} else if (ip_proto == 17) {
    if (udp_data_len >= 1 && udp_data[0] >= 90 && udp_data[0] <= 110) {
        // Game UDP packet
    }
}
```

### 2. Pure-Network Session Key Discovery
TCP payloads are fed into `session_tracker_feed_tcp` (`protocol/sessiontracker.c`) to extract the session's encryption key (`tea_key`, `xor_mask`, and `permutation`) directly from network traffic.

### 3. Weapon Config Injection
Once a valid session key is captured, `InjectWeaponConfigs` builds encrypted weapon configuration packets and injects them as inbound UDP packets:

```c
size_t game_len = config_generator_build_packet(
    p_idx, spread_pct, lead,
    ctx->tea_key, ctx->xor_mask, ctx->permutation,
    game_payload, sizeof(game_payload)
);
```

### 4. In-Flight Packet Modification
Game UDP packets are passed to `packet_dispatcher_process` (`tunnel/packetdispatcher.c`), which decrypts the payload, applies hitbox/collider modifications, re-encrypts, and recalculates checksums before re-injection:

```c
int res = packet_dispatcher_process(
    ec->ctx, *ec->spread_pct,
    pkt, (size_t)recv_len, PKT_BUF_SIZE,
    &out_len, &ds
);
if (res == 1) {
    WinDivertHelperCalcChecksums(pkt, (UINT)out_len, &addr, 0);
}
```
