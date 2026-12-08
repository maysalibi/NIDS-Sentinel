"""Bidirectional flow aggregation and sliding-window host feature extraction."""

from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field

from .models import FlowFeatures, PacketRecord, TrafficClass


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0) over a payload sample."""
    if not data:
        return 0.0
    sample = data[:1024]
    total = len(sample)
    counts = Counter(sample)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


@dataclass
class _FlowAccumulator:
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: float
    last_time: float
    packet_count: int = 0
    byte_count: int = 0
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    is_encrypted: bool = False
    tls_version: str = ""
    tls_sni: str = ""
    tls_ja3: str = ""
    tls_cipher_count: int = 0
    lengths: deque[int] = field(default_factory=lambda: deque(maxlen=256))
    iats: deque[float] = field(default_factory=lambda: deque(maxlen=256))
    entropies: deque[float] = field(default_factory=lambda: deque(maxlen=64))
    ground_truth: TrafficClass | None = None


class FlowTracker:
    """Tracks active 5-tuple flows and per-host sliding-window behavioral features."""

    def __init__(
        self,
        window_sec: float = 5.0,
        flow_timeout_sec: float = 60.0,
        active_timeout_sec: float = 300.0,
        max_flows: int = 10000,
    ) -> None:
        self.window_sec = window_sec
        self.flow_timeout_sec = flow_timeout_sec
        self.active_timeout_sec = active_timeout_sec
        self.max_flows = max_flows
        self._flows: dict[tuple[str, str, int, int, str], _FlowAccumulator] = {}
        self._host_events: dict[str, deque[tuple[float, str, int, bool]]] = {}
        self._last_gc_ts: float = 0.0
        self.expired_flows: int = 0
        self.out_of_order_packets: int = 0

    def reset(self) -> None:
        self._flows.clear()
        self._host_events.clear()
        self._last_gc_ts = 0.0
        self.expired_flows = 0
        self.out_of_order_packets = 0

    @property
    def active_flow_count(self) -> int:
        return len(self._flows)

    def update(self, pkt: PacketRecord) -> FlowFeatures:
        """Ingest one packet and return updated FlowFeatures for its flow."""
        key = pkt.flow_key
        acc = self._flows.get(key)
        if acc is not None:
            idle_expired = (pkt.timestamp - acc.last_time) > self.flow_timeout_sec
            active_expired = (pkt.timestamp - acc.start_time) > self.active_timeout_sec
            if idle_expired or active_expired:
                self.expired_flows += 1
                acc = None

        if acc is None:
            flow_id = f"{pkt.src_ip}:{pkt.src_port}->{pkt.dst_ip}:{pkt.dst_port}/{pkt.protocol}"
            acc = _FlowAccumulator(
                flow_id=flow_id,
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_time=pkt.timestamp,
                last_time=pkt.timestamp,
            )
            self._flows[key] = acc

        if acc.packet_count > 0:
            if pkt.timestamp >= acc.last_time:
                acc.iats.append(pkt.timestamp - acc.last_time)
            else:
                self.out_of_order_packets += 1
                acc.start_time = min(acc.start_time, pkt.timestamp)

        acc.last_time = max(acc.last_time, pkt.timestamp)
        acc.packet_count += 1
        acc.byte_count += pkt.length

        if pkt.src_ip == acc.src_ip and pkt.src_port == acc.src_port:
            acc.fwd_packets += 1
            acc.fwd_bytes += pkt.length
        else:
            acc.bwd_packets += 1
            acc.bwd_bytes += pkt.length

        if pkt.tcp_flags & 0x02:
            acc.syn_count += 1
        if pkt.tcp_flags & 0x10:
            acc.ack_count += 1
        if pkt.tcp_flags & 0x04:
            acc.rst_count += 1
        if pkt.tcp_flags & 0x01:
            acc.fin_count += 1

        if pkt.is_encrypted:
            acc.is_encrypted = True
        if pkt.tls:
            if pkt.tls.version and not acc.tls_version:
                acc.tls_version = pkt.tls.version
            if pkt.tls.sni:
                acc.tls_sni = pkt.tls.sni
            if pkt.tls.ja3_hash:
                acc.tls_ja3 = pkt.tls.ja3_hash
            if pkt.tls.cipher_count > 0:
                acc.tls_cipher_count = pkt.tls.cipher_count

        if pkt.ground_truth is not None:
            acc.ground_truth = pkt.ground_truth

        acc.lengths.append(pkt.length)

        if pkt.payload:
            acc.entropies.append(shannon_entropy(pkt.payload))

        # Update sliding-window host events for pkt.src_ip
        is_pure_syn = (pkt.tcp_flags & 0x02) != 0 and (pkt.tcp_flags & 0x10) == 0
        host_q = self._host_events.setdefault(pkt.src_ip, deque())
        host_q.append((pkt.timestamp, pkt.dst_ip, pkt.dst_port, is_pure_syn))
        cutoff = pkt.timestamp - self.window_sec
        while host_q and host_q[0][0] < cutoff:
            host_q.popleft()

        unique_ports = len({ev[2] for ev in host_q if ev[2] > 0})
        unique_ips = len({ev[1] for ev in host_q})
        win_span = max(0.2, min(self.window_sec, (host_q[-1][0] - host_q[0][0]) if len(host_q) > 1 else 0.2))
        host_pkt_rate = len(host_q) / win_span
        host_syn_rate = sum(1 for ev in host_q if ev[3]) / win_span

        if pkt.timestamp - self._last_gc_ts > 10.0 or len(self._flows) > self.max_flows:
            self._evict_stale(pkt.timestamp)

        return self._build_features(acc, unique_ports, unique_ips, host_pkt_rate, host_syn_rate)

    def _build_features(
        self,
        acc: _FlowAccumulator,
        unique_ports: int,
        unique_ips: int,
        host_pkt_rate: float,
        host_syn_rate: float,
    ) -> FlowFeatures:
        duration = max(0.001, acc.last_time - acc.start_time)
        eff_dur = max(0.05, duration)
        pps = acc.packet_count / eff_dur
        bps = acc.byte_count / eff_dur

        avg_size = sum(acc.lengths) / len(acc.lengths) if acc.lengths else 0.0
        if len(acc.lengths) > 1:
            var_size = sum((x - avg_size) ** 2 for x in acc.lengths) / len(acc.lengths)
            std_size = math.sqrt(var_size)
        else:
            std_size = 0.0

        if acc.iats:
            iat_mean = sum(acc.iats) / len(acc.iats)
            if len(acc.iats) > 1 and iat_mean > 1e-6:
                iat_var = sum((x - iat_mean) ** 2 for x in acc.iats) / len(acc.iats)
                iat_cv = math.sqrt(iat_var) / iat_mean
            else:
                iat_cv = 1.0
        else:
            iat_mean = 0.0
            iat_cv = 1.0

        avg_entropy = sum(acc.entropies) / len(acc.entropies) if acc.entropies else 0.0
        syn_ack_ratio = acc.syn_count / max(1, acc.ack_count)
        upload_download_ratio = acc.fwd_bytes / max(1, acc.bwd_bytes)

        return FlowFeatures(
            flow_id=acc.flow_id,
            src_ip=acc.src_ip,
            dst_ip=acc.dst_ip,
            src_port=acc.src_port,
            dst_port=acc.dst_port,
            protocol=acc.protocol,
            start_time=acc.start_time,
            last_time=acc.last_time,
            duration=duration,
            packet_count=acc.packet_count,
            byte_count=acc.byte_count,
            fwd_packets=acc.fwd_packets,
            bwd_packets=acc.bwd_packets,
            fwd_bytes=acc.fwd_bytes,
            bwd_bytes=acc.bwd_bytes,
            packets_per_sec=pps,
            bytes_per_sec=bps,
            avg_packet_size=avg_size,
            std_packet_size=std_size,
            syn_count=acc.syn_count,
            ack_count=acc.ack_count,
            rst_count=acc.rst_count,
            fin_count=acc.fin_count,
            syn_ack_ratio=syn_ack_ratio,
            upload_download_ratio=upload_download_ratio,
            iat_mean=iat_mean,
            iat_cv=iat_cv,
            payload_entropy=avg_entropy,
            is_encrypted=acc.is_encrypted,
            tls_sni=acc.tls_sni,
            tls_ja3=acc.tls_ja3,
            host_unique_dst_ports=unique_ports,
            host_unique_dst_ips=unique_ips,
            host_packet_rate=host_pkt_rate,
            host_syn_rate=host_syn_rate,
            ground_truth=acc.ground_truth,
            tls_version=acc.tls_version,
            tls_cipher_count=acc.tls_cipher_count,
        )

    def _evict_stale(self, now: float) -> None:
        self._last_gc_ts = now
        stale_keys = [k for k, f in self._flows.items() if (now - f.last_time) > self.flow_timeout_sec]
        for k in stale_keys:
            del self._flows[k]
            self.expired_flows += 1
        if len(self._flows) > self.max_flows:
            ordered = sorted(self._flows.items(), key=lambda kv: kv[1].last_time)
            for k, _ in ordered[: len(self._flows) - self.max_flows]:
                del self._flows[k]
                self.expired_flows += 1
        # Evict stale host sliding windows to prevent unbounded memory growth
        host_cutoff = now - max(self.window_sec * 2.0, 10.0)
        stale_hosts = [h for h, q in self._host_events.items() if not q or q[-1][0] < host_cutoff]
        for h in stale_hosts:
            del self._host_events[h]
