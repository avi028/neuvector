# DNS packet parsing in NeuVector `dp` — full walkthrough

## 0. eBPF vs user mode

There is **no eBPF** in this repo and none in the DNS path. The only BPF is:

- `agent/probe/filter.go` — a classic BPF (cBPF) socket filter on a netlink socket for process fork/exit events (unrelated to networking/DNS)
- libpcap BPF filter in offline `pcap` mode

| Layer | Where | What it does |
|---|---|---|
| Kernel plumbing | TC `u32` filters + actions, installed by Go agent via `tc` CLI (`agent/pipe/tc.go`) | Creates `vin`/`vex` veth pairs per pod, `tc qdisc ingress`, `u32` match + `action mirred egress mirror` to enforcer ports, `pedit` MAC rewrite to `NeuV` (`4e:65:75:56`), `drop` for enforcer-generated packets. Not eBPF. |
| Kernel plumbing (alt) | NFQUEUE (`dp/nfq.c`, `libnetfilter_queue`) | Cilium protect mode: netfilter queues packets to user space with fake L2; `dpi_recv_packet()` returns accept/drop. |
| Kernel→user capture | AF_PACKET `SOCK_RAW` + TPACKET mmap ring (`dp/ring.c`) | `dp` binds raw packet sockets per interface/netns, mmaps RX/TX rings (`dp_ring_v1`; v3 disabled by `if (0)` at `dp/ring.c:431`), epoll loop, forwards via TX ring. |
| User mode | `dp/dpi/...` (C) | 100% of DNS parsing, session tracking, TCP reassembly, policy, threat detection, FQDN snooping. |
| User mode (control/agent) | `agent/dp/*.go`, `agent/policy`, `agent/timer.go` | Pushes FQDN/IP policy to `dp` over Unix datagram JSON, consumes binary notifications, syncs wildcard-FQDN mappings via cluster KV. |

## 1. Wire to `dpi_recv_packet()`

1. Per data thread (`dp_data_thr`, `dp/pkt.c:858`): `THREAD_ID = thr_id`, `rcu_register_thread()`, `dpi_init(DPI_INIT)`, epoll loop.
2. `dp_rx()` → `dp_ring_v1()` (`dp/ring.c:149`) reads frames, fills `io_ctx_t` (`tick`, `stats_slot`, `ep_mac`, `tap`, `tc`, `quar`, `nfq`), calls `dpi_recv_packet(&context, frame, len)`.
3. `dpi_recv_packet()` (`dp/dpi/dpi_entry.c:417`):
   - resets `th_packet`; snapshots config (`th_internal_subnet4`, `th_disable_net_policy`, `th_detect_unmanaged_wl`, …)
   - L2 lookup: `ethhdr`; TC mode MACs carry `NeuV` prefix → `g_ep_map` (RCU hash MAC → `io_mac_t` → `io_ep_t`); tap/inline matches `ctx->ep_mac`; proxymesh `lkst` prefix on `lo`; NFQ uses context MAC. `dst == ctx->ep_mac` → `DPI_PKT_FLAG_INGRESS`.
   - broadcast/multicast in non-TC forwarded untouched.
   - `dpi_parse_ethernet()` (L3/L4) → `dpi_inspect_ethernet()` (session + L7 + policy + threats) → forward or drop.

## 2. L3/L4 parsing for DNS (`dp/dpi/dpi_packet.c`)

- IPv4 (`dpi_parse_ipv4_hdr`/`dpi_parse_ipv4`, 644–739): caplen, version, IHL, `tot_len`; optional checksum fix; sets `l4`, `len`. Fragments (`MF`/offset) → `dpi_ip_defrag()` reassembly (`asm_t` interval tree keyed `(src,dst,ipid,ingress)`, teardrop check, 10s timeout) before L4.
- IPv6 (`dpi_parse_ipv6*`, 742–872): validates header/payload len, walks extension headers (`FRAGMENT`, `AH`, `HOPOPTS`, `ROUTING`, `DSTOPTS`), `dpi_ipv6_defrag()`.
- UDP (`dpi_parse_udp`, 408–450): `udp_len ≥ 8`, optional checksum, sets `sport`, `dport`, **`raw.ptr/len` = DNS message** (UDP payload after 8-byte header), `raw.seq = 0`.
- TCP (`dpi_parse_tcp`, 561–641): header/doff checks, bad-flag bitmask rejection, options (MSS/wscale/SACK/timestamps), `sport/dport`, `raw.ptr` = TCP payload, `raw.seq = th_seq`.
- Malformed L2/L3/L4 → `DPI_THRT_BAD_PACKET` (`LOG_BAD_PKT`) and `DPI_ACTION_DROP`.

## 3. Session layer for DNS (`dp/dpi/dpi_session.c`)

### UDP DNS
`dpi_udp_tracker()` (942–985):
- first packet: direction heuristic is DNS-aware:
  - `dport == 53` (also 67 DHCP, 5353 mDNS) → `to_server = true`
  - `sport == 53` → `to_server = false`
  - else `udp_mid_session_direction()` (check endpoint app map; else assume workload is client)
- `dpi_session_create()`: runs `dpi_policy_lookup()` (action `OPEN` if no policy, `DENY` → drop), charges session meters, timeout `SESS_TIMEOUT_UDP = 30s`, inserts into `th_session4_map`/`th_session6_map` keyed `(client ip/port, server ip/port, proto, INGRESS)`, inits assembly caches.
- subsequent packets: `dpi_session_timer_refresh(s)`, `p->raw.seq = this_wing->next_seq`.
- no UDP reassembly: each datagram parsed standalone.

### TCP DNS
`dpi_tcp_tracker()` (1510+): full TCP state machine (`tcp_update_state`), seq/window tracking, handshake, mid-stream detection.
- reassembly: `tcp_assembly()` (1416) stores out-of-order/retransmitted segments in `w0->asm_cache`, `asm_construct()` fills `p->asm_pkt` + `DPI_PKT_FLAG_ASSEMBLED`; `dpi_proto_parser()` switches `p->pkt_buffer` to `&p->asm_pkt`.
- TCP session timeouts: 20s open, 30s active-nodata, 1200s active, 90s half-close, 15s close.

### Session lookup nuance
`dpi_session_lookup()` (417) tries client-side then server-side keys. Key includes `SESS_FLAGS_FOR_LOOKUP = INGRESS | FAKE_EP` (`dpi_session.c:28`). Ingress query (workload = DNS server) stored with INGRESS; egress reply (workload sends reply) matches on second (server-side) lookup with `this_wing = &s->server`. Egress query (workload = client) + ingress response matches on second lookup too.

## 4. Parser lifecycle for DNS (`dp/dpi/dpi_parser.c`, `dpi_dns.c`)

- registration (`dpi_parser_setup()`, `dpi_parser.c:365`): `dpi_dns_tcp_parser()` and `dpi_dns_udp_parser()` at index `DPI_PARSER_DNS` (3) in `g_tcp_parser` / `g_udp_parser`. `dpi_parser_2_app[DPI_PARSER_DNS] = DPI_APP_DNS (1004)`.
- new session: `dpi_recruit_parser()` calls each `new_session` → both DNS parsers `dpi_hire_parser(p)` (sets bit in `s->parser_bits`).
- every packet: `dpi_proto_parser()` (`dpi_parser.c:197`) loops hired parsers and calls `parser(p)`. When one remains it becomes `only_parser` (`LAST_PARSER`); `dpi_finalize_parser()` sets `FINAL_PARSER`, `s->app`/`base_app = DPI_APP_DNS`, `dpi_ep_set_proto()`/`dpi_ep_set_app()` update endpoint `app_map` (port 53, UDP/TCP, app 1004), `DPI_SESS_FLAG_POLICY_APP_READY`, `dpi_policy_reeval()`. A finalized parser keeps running on later packets (`ONLY_PARSER` path) for threat detection.
- `dpi_fire_parser()` drops interest; `parser_data` freed (`dns_tcp_delete_data`).
- **Port gate**: both parsers immediately `dpi_fire_parser()` if `sport != 53 && dport != 53` (mDNS 5353 only special-cased in UDP session tracker, not parser).
- **Mid-stream**: DNS parsers define no `midstream`/`new_mid_sess` callbacks → not recruited for mid-stream TCP sessions. TCP parser fires if first packet is from server (`!dpi_is_client_pkt`, "Not DNS: First packet from server"). UDP has no such check — response-only UDP DNS still parsed (direction from `sport == 53`).

## 5. DNS message parser (`dp/dpi/parsers/dpi_dns.c`)

### 5.1 Header (`dns_hdr_t`, 114–143)
12-byte DNS header as endian-aware bitfield struct: `id`, `qr`, `opcode` (4 bits), `aa`, `tc`, `rd`, `ra`, `z`, `ad`, `cd`, `rcode`, then `qd_count`, `an_count`, `ns_count`, `ar_count` (network order, `ntohs`).

`dns_parser()` (351):
1. **Opcode allowlist**: `QUERY(0)`, `IQUERY(1)`, `STATUS(2)`, `NOTIFY(4)`, `UPDATE(5)`; else `-1`.
2. **Query sanity**: if `!qr` and `(qd_count == 0 || an_count != 0)` and opcode not `NOTIFY`/`UPDATE` → `-1`.
3. `shift = sizeof(dns_hdr_t)` (12).
4. `qd = ntohs(qd_count)`, `an = ntohs(an_count)`.
5. **Record-count cap**: only if `(qd + an) < MAX_RECORD_NUM (256)` does it `calloc` `questions[qd]` and `answers[an]`; else arrays NULL and only structure validated. (If exactly one alloc fails, both freed/NULL.)
6. Questions: `dns_question(p, ptr, len, shift, qd, questions, &qt_count)`.
7. Answers: `dns_answer(p, ptr, len, shift, an, answers, &aw_count)`.
8. If `qt_count > 0 && aw_count > 0` → `get_domain_ip_mapping()`.
9. Authority (`ns_count`) and Additional (`ar_count`): `dns_answer(..., NULL, NULL)` validated and skipped.
10. Returns `shift` = bytes consumed. **With compression pointers `shift` counts the 2-byte pointer at the use site, so it may be smaller than actual message length.**

### 5.2 Name decoding (`get_dns_name`, 146–230)
From `ptr + shift`, bounds-checked against `ptr + len`:
- **`(*np) & 0xc0 == 0x00` — label**: `size = *np`; `0` terminates (strips trailing dot, returns `total`, +1 if no pointer jump); else validate `np + size < end`, output buffer `MAX_LABEL_LEN = 256`, copy label, append `.`. `total` counts only original-position bytes.
- **`0xc0` — compression pointer**: 14-bit offset `((*np & 0x3f) << 8) + *(np+1)`; validate `offset < len`; `np = ptr + offset`; `total += 2` only for first pointer.
  - **Loop protection**: `loop` counts pointer jumps; `loop > ALLOW_POINTER_NUMBER (63)` → **`DPI_THRT_DNS_LOOP_PTR`** threat (`"DNS pointer loop=%d"`) and `-1`.
- **`0x40` — RFC 2673 extended/bitstring label**: `size = ((count-1) << 3) + 1`; requires `len >= size + 2`; returns `size + 2`.
- **`0x80` / default**: `-1`.
- walk off buffer (`np >= end`) → `-1`.

### 5.3 Question parsing (`dns_question`, 263–296)
For each of `count`:
1. decode name into `labels`; `shift += jump + 4` (name + 2-byte QTYPE + 2-byte QCLASS); `if (shift > len) return -1`.
2. `type = ntohs(*(uint16_t *)(ptr + shift - 4))`.
3. QTYPE checks:
   - `A (1)` and `questions != NULL` and `jump > 1`: copy name into `questions[qt_count++]`.
   - `AXFR (252)` / `IXFR (251)` → **`DPI_THRT_DNS_ZONE_TRANSFER`**.
   - `NULL (10)` → **`DPI_THRT_DNS_TYPE_NULL`**.

### 5.4 Answer parsing (`dns_answer`, 298–349)
Used for AN, NS, AR:
1. owner name (`get_dns_name`), `shift += jump`.
2. need 10 bytes: `type` at `ptr+shift`, `rd_len` at `ptr+shift+8`; `shift += 10`; require `shift + rd_len <= len`.
3. `type == A (1) && rd_len == 4 && answers != NULL && jump > 1`: record `{question = owner name, ip4 = 4 bytes, ip = true}`, `aw_count++`.
4. `type == CNAME (5) && answers != NULL && jump > 1`: decode target name with `get_dns_name(..., shift, cname)`; if `ret > 1` record `{question, cname, ip = false}`.
5. `shift += rd_len` (skips RDATA for other types: TXT/AAAA/OPT/...).
6. with `answers == NULL` (NS/AR): validation only.

### 5.5 Mapping questions → IPs (`get_domain_ip_mapping`, 233–261)
For each question: `name = questions[i].question`; loop answers:
- `strcasecmp(name, answers[j].question) == 0`:
  - IP answer → append `ip4` to `ips[]`
  - CNAME → `name = answers[j].cname` (chases alias chain; depends on answer ordering)
- if any IPs: `snooped_fqdn_ipv4_mapping(name, ips, cnt)` (policy learning) and `sniff_ip_fqdn_storage(name, ips, cnt)` (telemetry).
- Quirk: `dns_parser` passes `qd`/`an` (header counts) instead of `qt_count`/`aw_count`; unused slots are `calloc` zeroed → harmless empty-name comparisons.

## 6. UDP vs TCP transport

### UDP (`dns_udp_parser`, 571–601)
- `ptr = raw.ptr`, `len = raw.len`; port 53 gate else fire.
- `shift = dns_parser(p, ptr, len)`.
- **DNS overflow check** (only port 53 and `dpi_is_parser_final(p)` and `session->server.port == 53`):
  - `DNS_OVERFLOW_THRES = 2048`, `DNS_OVERFLOW_THREAT_SIZE = 1024`.
  - `len > 2048`: if `shift < 0 || len - shift > 1024` → **`DPI_THRT_DNS_OVERFLOW`** (`"DNS Overflow Attack: message=%u parsed=%u"`). Parser deliberately NOT fired so later packets still checked.
- else `shift < 0` → `dpi_fire_parser()`, log `"fake UDP DNS packet"`.
- else `dpi_finalize_parser()` → app `DPI_APP_DNS`.

### TCP (`dns_tcp_parser`, 461–558)
- port 53 gate; first packet allocates `dns_data_t` with per-wing `seq` from session init_seq; first packet from server → fire.
- **sequence alignment**: `w->seq == this_wing->init_seq` → packet start; `dpi_is_seq_in_pkt(p, w->seq)` → skip parsed prefix; else fire.
- **length-prefixed loop** (2-byte big-endian length before each message):
  - `len < 2` → wait.
  - `msg_len = ntohs(*(uint16_t *)ptr)`.
  - oversized (`msg_len > 2048 || len > 2048`) and final and server port 53 → log oversized, skip strict length check for later overflow detection.
  - else `msg_len > DNS_TCP_MAX_MSG_LEN (4096) || msg_len < sizeof(dns_hdr_t) (12)` → fire.
  - `msg_len > len - 2` → wait for more (reassembly/next segment).
  - skip 2-byte length; `shift = dns_parser(p, ptr, len)`.
  - overflow rule: big && final && server port 53 → `shift < 0 || msg_len - shift > 1024` triggers `DPI_THRT_DNS_OVERFLOW`; else `shift < 0` → fire, log `"fake TCP DNS packet"`, return.
  - `dpi_finalize_parser()`.
  - **advance by `msg_len`, not `shift`**: `ptr += msg_len; len -= msg_len; w->seq = dpi_ptr_2_seq(p, ptr); dpi_set_asm_seq(p, w->seq)`.
  - loop for multiple messages in one buffer.
- `dpi_set_asm_seq()` tells session/TCP reassembly consumption progress.

## 7. What DNS parsing feeds

### 7.1 Threats (`dp/dpi/dpi_log.c`, `defs.h`)
| Threat | Enum | ID | Severity | Default action | Enabled |
|---|---|---|---|---|---|
| DNS pointer loop | `DPI_THRT_DNS_LOOP_PTR` | 2007 | Critical | DROP | yes |
| DNS overflow | `DPI_THRT_DNS_OVERFLOW` | 2017 | Critical | ALLOW (`// FIXME: Make it drop`) | yes |
| DNS zone transfer (AXFR/IXFR) | `DPI_THRT_DNS_ZONE_TRANSFER` | 2019 | Critical | DROP | yes |
| DNS NULL type | `DPI_THRT_DNS_TYPE_NULL` | 2021 | Critical | ALLOW | **no** |

`dpi_threat_trigger()` → `dpi_threat_trigger_dir()` (464): checks `dpi_threat_status(idx)`, `dpi_set_action(p, action)`, sets severity/`threat_id`, `DPI_SESS_TERM_THREAT` for DROP/RESET, dedups via `th_log_map` (per-MAC+threat cache with count aggregation), builds `DPMsgThreatLog` via `log_common`/`log_packet_detail` (5-tuple, app, packet snippet up to `DPLOG_MAX_PKT_LEN=2048`), calls `g_io_callback->threat_log()` → `dp_ctrl_threat_log()` → notify socket to agent (or embed callback).

`DPI_THRT_DNS_TUNNELING` (2024) is **not triggered by the DNS parser**; detection is in Go agent (`agent/probe/process.go` iodine/iodined/dnscat/dns2tcp; `agent/timer.go:512` `prober.CheckDNSTunneling()` tags connections). `dp` supports it by reporting UDP DNS sessions more often: `DPI_CONNECT_REPORT_INTERVAL_SHORT = 15s` vs 60s (`dpi_packet.c:1066-1070`).

### 7.2 FQDN → IP policy (controller/agent → dp)
- JSON `ctrl_cfg_set_fqdn` `{fqdn_name, fqdn_ips[], vhost}` (`agent/dp/ctrl.go:669`, `dp/ctrl.c:1465`).
- `config_fqdn_ipv4_mapping(g_fqdn_hdl, name, ip, vh)` (`dpi_policy.c:1792`): `fqdn_record_t` with `code`, `vh`, wildcard flag if `*.suffix`; maps `fqdn_name_map` (name→record) and `fqdn_ipv4_map` (IP→record list) with bidirectional lists.
- on policy lookup (`dpi_policy_lookup` → `dpi_policy_lookup_by_key`): if `DPI_POLICY_HAS_FQDN(hdl)`, IP looked up in `fqdn_ipv4_map`; `policy_match_ipv4_fqdn_code()` (`dpi_policy.c:1890`) substitutes FQDN `code` into key (`key.sip`/`key.dip`) and looks up rule. For vhost-based rules (`vh=true`), session `vhost` (HTTP `Host:` header, `dpi_http.c:650`) matched exact/wildcard; if vhost not ready → `CHECK_VH` and re-eval later.
- **DNS snooping** for wildcard FQDN: `snooped_fqdn_ipv4_mapping()` (`dpi_policy.c:2001`) matches observed A-answer name against configured records — exact (lowercased) and progressive wildcard suffixes (`*.example.com`, `*.com`) — `associate_ip_record()`.
- exported: `dp_ctrl_update_fqdn_ip()` (`ctrl.c:2882`, every 2s) scans `record_updated` and sends `DP_KIND_FQDN_UPDATE` (`DPMsgFqdnIpHdr`: name, `DPFQDN_IP_FLAG_VH`, up to `FQDN_IPS_PER_MSG` IPs). Agent `dpMsgFqdnIpUpdate()` (`agent/dp/dp.go:241`) → `DP_TASK_FQDN_IP` → `fqdnIpCache` → `putFqdnIps()` (`agent/timer.go:292`) writes gzipped `CLUSFqdnIp` to cluster KV `fqdn/ip/<hostID>/<name>`. `PushFqdnInfoToDP()` (`agent/policy/network.go:1499`) reads them and calls `DPCtrlSetFqdnIp()` to push back into `dp` and share across agents/controllers. `ctrl_cfg_del_fqdn` removes entries.

### 7.3 IP→FQDN telemetry storage
`sniff_ip_fqdn_storage(name, ips, cnt)` (`dpi_policy.c:2278`):
- for each **non-internal** IP (`!dpi_is_ip4_internal`): insert/update `th_ip_fqdn_storage_map` keyed by IP `{ip, name}`, 1800s timer (`IP_FQDN_STORAGE_ENTRY_TIMEOUT`).
- `dp_ctrl_update_ip_fqdn_storage()` (`ctrl.c:2941`) sends `DP_KIND_IP_FQDN_STORAGE_UPDATE`; expiry → `dp_ctrl_release_ip_fqdn_storage()` → `DP_KIND_IP_FQDN_STORAGE_RELEASE`.
- agent (`agent/dp/dp.go:287/314`, `agent/timer.go:220-231`) keeps `ipFqdnStorageCache[ip] = name`; `conn2CLUS()` (`agent/timer.go:687`) fills `CLUSConnection.FQDN` for external-peer connections.

## 8. End-to-end summary (UDP DNS query for `www.example.com`)

1. Pod sends UDP/53 query → `tc` mirrors to enforcer port → `dp` AF_PACKET ring → `dpi_recv_packet`.
2. L2 MAC lookup endpoint + direction; IPv4/UDP parse sets `sport`, `dport=53`, `raw` = DNS payload.
3. `dpi_session_lookup` misses → `dpi_udp_tracker` sees `dport==53` → `to_server=true` → creates session (policy lookup, meter, 30s timer) → `dpi_pkt_proto_parser` recruits parsers (DNS hired) → `dns_udp_parser`.
4. Port 53 OK → `dns_parser`: header (QR=0, QD=1, AN=0), question A name decode, AXFR/IXFR/NULL checks → `dpi_finalize_parser` → `s->app = DPI_APP_DNS (1004)`, endpoint app map updated, policy re-evaluated for `app=DNS` rules.
5. Response: same session (reverse lookup), `dns_parser` validates question + answer, records A/CNAME, `get_domain_ip_mapping` learns IPs → `snooped_fqdn_ipv4_mapping` + `sniff_ip_fqdn_storage`. Oversized (>2KB, parsed tail >1KB) → `DPI_THRT_DNS_OVERFLOW`. Pointer loop/zone transfer threats go through threat log callback.
6. Control thread every 2s ships learned FQDN→IP (`DP_KIND_FQDN_UPDATE`) and IP→FQDN updates; agent pushes wildcard mappings into cluster store and back to `dp`.

**Debug:** `dp -p capture.pcap -d parser,policy,session,log` or the embed harness (`dp/embed/embed_dpi.c`).
