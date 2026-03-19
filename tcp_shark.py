#!/usr/bin/env python3
import sys
import re
import json
import argparse
import struct
from datetime import datetime, date, time, timezone
from dataclasses import dataclass
from typing import Optional, List, Dict, Any, Tuple, Iterator
from ipaddress import IPv4Address
 
 
HEX_LINE_RE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]{4,6})\s*:\s*(.*)$")
TIME_HHMMSS_RE = re.compile(r"^(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\.(?P<us>\d{6})\b")
TIME_EPOCH_RE = re.compile(r"^(?P<sec>\d+)\.(?P<frac>\d{1,9})\b")
 
 
@dataclass
class FieldSpec:
    name: str
    offset: int
    length: Optional[int]
    ftype: str
 
 
def _parse_int(s: str) -> int:
    if s.startswith(("0x", "0X")):
        return int(s, 16)
    return int(s, 10)
 
 
def parse_field_spec(raw: str) -> FieldSpec:
    """
    name:offset[:length][:type]
 
    Examples:
      ip_src:26:4:ipv4
      tcp_sport:34:2:u16be
      payload:54:16:bytes
      magic:0x2a::u8   (length omitted for scalar types is ok)
    """
    parts = raw.split(":")
    if len(parts) < 2:
        raise ValueError(f"invalid field spec {raw!r}, expected name:offset[:length][:type]")
 
    name = parts[0].strip()
    if not name:
        raise ValueError(f"invalid field spec {raw!r}, empty name")
 
    offset = _parse_int(parts[1].strip())
 
    length: Optional[int] = None
    ftype = "bytes"
 
    if len(parts) >= 3 and parts[2].strip() != "":
        length = _parse_int(parts[2].strip())
    if len(parts) >= 4 and parts[3].strip() != "":
        ftype = parts[3].strip().lower()
 
    return FieldSpec(name=name, offset=offset, length=length, ftype=ftype)
 
 
def _u_from(b: bytes, byteorder: str) -> int:
    return int.from_bytes(b, byteorder=byteorder, signed=False)
 
 
def decode_field(data: bytes, spec: FieldSpec) -> Any:
    off = spec.offset
    if off < 0:
        raise ValueError(f"field {spec.name}: offset must be >= 0")
    if off >= len(data):
        return None
 
    def take(n: int) -> bytes:
        if off + n > len(data):
            return data[off:]
        return data[off : off + n]
 
    t = spec.ftype
 
    if t in ("u8", "uint8"):
        b = take(1)
        return _u_from(b, "big") if len(b) == 1 else None
    if t in ("u16be", "uint16be"):
        b = take(2)
        return _u_from(b, "big") if len(b) == 2 else None
    if t in ("u16le", "uint16le"):
        b = take(2)
        return _u_from(b, "little") if len(b) == 2 else None
    if t in ("u32be", "uint32be"):
        b = take(4)
        return _u_from(b, "big") if len(b) == 4 else None
    if t in ("u32le", "uint32le"):
        b = take(4)
        return _u_from(b, "little") if len(b) == 4 else None
    if t in ("f32be", "float32be"):
        b = take(4)
        return struct.unpack("!f", b)[0] if len(b) == 4 else None
    if t in ("f32le", "float32le"):
        b = take(4)
        return struct.unpack("<f", b)[0] if len(b) == 4 else None
    if t in ("f64be", "float64be"):
        b = take(8)
        return struct.unpack("!d", b)[0] if len(b) == 8 else None
    if t in ("f64le", "float64le"):
        b = take(8)
        return struct.unpack("<d", b)[0] if len(b) == 8 else None
    if t == "ipv4":
        b = take(4)
        return str(IPv4Address(b)) if len(b) == 4 else None
    if t == "mac":
        b = take(6)
        return ":".join(f"{x:02x}" for x in b) if len(b) == 6 else None
 
    n = spec.length
    if n is None:
        n = len(data) - off
    b = take(n)
 
    if t in ("hex", "bytes_hex"):
        return b.hex()
    if t in ("ascii", "utf8", "utf-8"):
        try:
            return b.decode("utf-8", errors="replace")
        except Exception:
            return None
    if t in ("bytes", "raw"):
        return b.hex()
 
    raise ValueError(f"field {spec.name}: unsupported type {spec.ftype!r}")
 
def _parse_time_from_summary(summary: Optional[str]) -> Optional[float]:
    """
    Returns seconds as float, parsed from summary prefix if present.
    Supports:
      - HH:MM:SS.uuuuuu  (tcpdump default timestamp)
      - epoch.frac       (tcpdump -tt / -ttt variants)
    """
    if not summary:
        return None
    s = summary.lstrip()
    m = TIME_HHMMSS_RE.match(s)
    if m:
        h = int(m.group("h"))
        mi = int(m.group("m"))
        se = int(m.group("s"))
        us = int(m.group("us"))
        return h * 3600 + mi * 60 + se + us / 1_000_000.0
    m = TIME_EPOCH_RE.match(s)
    if m:
        sec = int(m.group("sec"))
        frac = m.group("frac")
        # normalize to nanoseconds precision then to seconds
        frac = (frac + "0" * 9)[:9]
        ns = int(frac)
        return sec + ns / 1_000_000_000.0
    return None


def _parse_datetime_from_summary(summary: Optional[str]) -> Optional[datetime]:
    """
    Best-effort conversion to a real datetime:
      - HH:MM:SS.uuuuuu -> today + that time (local naive)
      - epoch.frac      -> fromtimestamp(...) (local naive)
    """
    if not summary:
        return None
    s = summary.lstrip()
    m = TIME_HHMMSS_RE.match(s)
    if m:
        h = int(m.group("h"))
        mi = int(m.group("m"))
        se = int(m.group("s"))
        us = int(m.group("us"))
        return datetime.combine(date.today(), time(h, mi, se, us))
    m = TIME_EPOCH_RE.match(s)
    if m:
        sec = int(m.group("sec"))
        frac = m.group("frac")
        frac = (frac + "0" * 9)[:9]
        ns = int(frac)
        return datetime.fromtimestamp(sec + ns / 1_000_000_000.0)
    return None

def _is_number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)

 
def _looks_like_packet_start(line: str) -> bool:
    if not line.strip():
        return False
    s = line.strip()
    # Filter tcpdump status lines
    if s.startswith(("tcpdump:", "listening on ", "dropped privs to ")):
        return False
    # Heuristic: tcpdump summary lines typically contain "IP " or "IP6 " or "ARP,"
    # and are not hex dump lines.
    if HEX_LINE_RE.match(line):
        return False
    if " IP " in f" {line} " or " IP6 " in f" {line} " or line.startswith("IP ") or line.startswith("IP6 "):
        return True
    if line.startswith("ARP,") or " ARP," in line:
        return True
    if re.match(r"^\d{2}:\d{2}:\d{2}\.\d{6}\s+", line) and ("IP " in line or "IP6 " in line or "ARP," in line):
        return True
    # Fallback: any non-indented non-hexdump line is likely a new packet summary.
    if line[:1].isspace():
        return False
    return True
 
 
def _parse_hex_dump_lines(lines: List[str]) -> bytes:
    chunks: List[Tuple[int, bytes]] = []
    for ln in lines:
        m = HEX_LINE_RE.match(ln)
        if not m:
            continue
        off_hex = m.group(1)
        rest = m.group(2)
        off = int(off_hex, 16)
        toks = rest.split()
        out_bytes: List[int] = []
        for t in toks:
            if len(t) == 2 and re.fullmatch(r"[0-9a-fA-F]{2}", t):
                out_bytes.append(int(t, 16))
                continue
            if len(t) == 4 and re.fullmatch(r"[0-9a-fA-F]{4}", t):
                out_bytes.append(int(t[0:2], 16))
                out_bytes.append(int(t[2:4], 16))
                continue
            break
        bs = bytes(out_bytes)
        if bs:
            chunks.append((off, bs))
 
    if not chunks:
        return b""
 
    chunks.sort(key=lambda x: x[0])
    max_end = max(off + len(b) for off, b in chunks)
    buf = bytearray(b"\x00" * max_end)
    written = bytearray(b"\x00" * max_end)
    for off, b in chunks:
        end = off + len(b)
        buf[off:end] = b
        written[off:end] = b"\x01" * len(b)
 
    # Trim trailing zeros that were never written (keep real zeros if present).
    i = len(buf)
    while i > 0 and written[i - 1] == 0:
        i -= 1
    return bytes(buf[:i])
 
 
def iter_packets_from_stdin() -> Iterator[Dict[str, Any]]:
    cur_summary: Optional[str] = None
    cur_hex_lines: List[str] = []
 
    def flush() -> Optional[Dict[str, Any]]:
        nonlocal cur_summary, cur_hex_lines
        if cur_summary is None and not cur_hex_lines:
            return None
        payload = _parse_hex_dump_lines(cur_hex_lines)
        pkt = {
            "summary": cur_summary,
            "raw_len": len(payload),
            "raw": payload,
        }
        cur_summary = None
        cur_hex_lines = []
        return pkt
 
    for line in sys.stdin:
        line = line.rstrip("\n")
        if _looks_like_packet_start(line):
            pkt = flush()
            if pkt is not None:
                yield pkt
            cur_summary = line
            continue
        if HEX_LINE_RE.match(line):
            cur_hex_lines.append(line)
            continue
        # ignore other lines (like blank separators or tcpdump verbosity)
 
    pkt = flush()
    if pkt is not None:
        yield pkt
 
 
def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="tcp_shark",
        description="Parse tcpdump output from stdin and extract fields at fixed offsets from hex dumps.",
    )
    ap.add_argument(
        "fields",
        nargs="*",
        help="Field specs as positional args (same as --field). Example: v:0x338:0x2:hex",
    )
    ap.add_argument(
        "--field",
        action="append",
        default=[],
        help="Field spec: name:offset[:length][:type]. Types: u8,u16be,u16le,u32be,u32le,f32be,f32le,f64be,f64le,ipv4,mac,bytes,hex,ascii",
    )
    ap.add_argument(
        "--require-hex",
        action="store_true",
        help="Only output packets that include hex dump bytes (requires tcpdump -x/-xx/-X/-XX).",
    )
    ap.add_argument(
        "--output",
        choices=["jsonl", "json"],
        default="jsonl",
        help="Output format.",
    )
    ap.add_argument(
        "--include-raw-hex",
        action="store_true",
        help="Include full raw bytes as hex string (can be large).",
    )
    ap.add_argument(
        "--plot",
        action="append",
        default=[],
        help="Plot a numeric field over time (PNG). Can be repeated. Example: --plot v",
    )
    ap.add_argument(
        "--plot-out",
        default="tcp_shark.png",
        help="Output PNG path for plot (default: tcp_shark.png).",
    )
    ap.add_argument(
        "--plot-title",
        default="tcp_shark",
        help="Plot title.",
    )
    ap.add_argument(
        "--plot-x",
        choices=["relative", "absolute"],
        default="relative",
        help="Plot x-axis: relative seconds since first point, or absolute time (default: relative).",
    )
    args = ap.parse_args(argv)
 
    all_fields: List[str] = []
    if args.field:
        all_fields.extend(args.field)
    if args.fields:
        all_fields.extend(args.fields)
    specs = [parse_field_spec(x) for x in all_fields]
 
    series: Dict[str, List[Tuple[Any, float]]] = {name: [] for name in args.plot}
    t0s: Optional[float] = None
    t0dt: Optional[datetime] = None

    if args.output == "json":
        out: List[Dict[str, Any]] = []

    interrupted = False
    try:
        for idx, p in enumerate(iter_packets_from_stdin(), start=1):
            raw: bytes = p["raw"]
            if args.require_hex and not raw:
                continue
            rec: Dict[str, Any] = {
                "index": idx,
                "summary": p["summary"],
                "raw_len": len(raw),
            }
            if args.include_raw_hex:
                rec["raw_hex"] = raw.hex()
            for spec in specs:
                rec[spec.name] = decode_field(raw, spec)

            if series:
                if args.plot_x == "absolute":
                    dt = _parse_datetime_from_summary(rec.get("summary"))
                    if dt is None:
                        dt = datetime.fromtimestamp(float(idx))
                    if t0dt is None:
                        t0dt = dt
                    x = dt
                else:
                    ts = _parse_time_from_summary(rec.get("summary"))
                    if ts is None:
                        ts = float(idx)
                    if t0s is None:
                        t0s = ts
                    x = ts - t0s
                for name in list(series.keys()):
                    v = rec.get(name)
                    if _is_number(v):
                        series[name].append((x, float(v)))
            if args.output == "json":
                out.append(rec)
            else:
                sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    except KeyboardInterrupt:
        interrupted = True
 
    if args.output == "json":
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    if series:
        try:
            import os
            import tempfile
            import matplotlib

            if not os.environ.get("MPLCONFIGDIR"):
                os.environ["MPLCONFIGDIR"] = tempfile.mkdtemp(prefix="tcp_shark-mpl-")
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
            import matplotlib.dates as mdates
        except Exception as e:
            sys.stderr.write(f"plot requested but matplotlib not available: {e}\n")
            return 2

        plt.figure(figsize=(10, 4))
        for name, pts in series.items():
            if not pts:
                continue
            xs = [p[0] for p in pts]
            ys = [p[1] for p in pts]
            plt.plot(xs, ys, label=name)
        plt.title(args.plot_title)
        if args.plot_x == "absolute":
            plt.xlabel("time")
            ax = plt.gca()
            ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
            plt.gcf().autofmt_xdate()
        else:
            plt.xlabel("time (s)")
        plt.ylabel("value")
        if len(series) > 1:
            plt.legend()
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig(args.plot_out, dpi=150)
    return 130 if interrupted else 0
 
 
if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

