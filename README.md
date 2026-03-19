# tcp_shark

一个从 **tcpdump 输出（管道输入）** 里解析十六进制 hexdump，并按 **固定字节偏移** 提取字段的小工具。

## 使用前提

你需要让 `tcpdump` 输出包含 hexdump（否则没有原始字节可按偏移解析）：

- `-x` / `-xx`：输出十六进制
- `-X` / `-XX`：十六进制 + ASCII（也可解析）

## 快速开始

从 stdin 读取 `tcpdump` 输出，按偏移提取字段，输出 JSON Lines（每个包一行 JSON）：

```bash
sudo tcpdump -i any -nn -vv -xx -s 0 'tcp' | \
  python3 tcp_shark.py \
    --field ip_src:26:4:ipv4 \
    --field ip_dst:30:4:ipv4 \
    --field tcp_sport:34:2:u16be \
    --field tcp_dport:36:2:u16be \
    --require-hex
```

说明（以 **Ethernet + IPv4** 为例）：

- 以太网头 14 字节，IPv4 源地址在以太网头后偏移 12，所以总偏移 \(14 + 12 = 26\)
- IPv4 目的地址偏移 \(14 + 16 = 30\)
- TCP 源/目的端口：IPv4 头默认 20 字节（无 options）时，TCP 头从 \(14 + 20 = 34\) 开始

> 注意：如果 IPv4 头有 options（IHL > 5），TCP 头起始偏移会变化；这类场景建议后续增加“按协议解析”的模式。

## 字段语法

`--field name:offset[:length][:type]`

- **name**：输出字段名
- **offset**：字节偏移（支持十进制或 `0x` 十六进制）
- **length**：可选；对 `bytes/ascii/hex` 这类需要长度的类型建议填写
- **type**：
  - 标量：`u8` `u16be` `u16le` `u32be` `u32le` `f32be` `f32le` `f64be` `f64le`
  - 地址：`ipv4` `mac`
  - 字节串：`bytes`（默认，输出 hex 字符串）`hex`（同 bytes）`ascii`

## 命令选项（当前支持）

脚本从 stdin 读取 `tcpdump` 输出：

```bash
tcpdump ... | ./tcp_shark.py [字段规则...] [选项...]
```

### 字段规则（两种写法等价）

- **位置参数**：`./tcp_shark.py v:0x338:0x2:hex`
- **显式参数**：`./tcp_shark.py --field v:0x338:0x2:hex`

字段规则格式：`name:offset[:length][:type]`（见上文“字段语法”）。

### 选项列表

- **`-h/--help`**：显示帮助
- **`--field <spec>`**：添加一个字段规则（可重复）
- **`fields ...`**：字段规则位置参数（与 `--field` 等价，可传多个）
- **`--require-hex`**：只输出包含 hexdump 字节的包（要求 tcpdump 使用 `-x/-xx/-X/-XX`）
- **`--output jsonl|json`**：输出格式（默认 `jsonl`）
- **`--include-raw-hex`**：在输出中附带整包 `raw_hex`（可能很大）
- **`--plot <field>`**：按时间对某个“数值字段”画折线图（PNG，可重复）
- **`--plot-out <path>`**：图像输出路径（默认 `tcp_shark.png`）
- **`--plot-title <title>`**：图标题（默认 `tcp_shark`）
- **`--plot-x relative|absolute`**：横轴为相对秒（默认）或真实时间

## 输出

- **jsonl（默认）**：每个包一行 JSON
- **json**：输出一个 JSON 数组

## 按时间画线（PNG）

如果摘要行带时间戳（例如 `12:34:56.123456`，或 `-tt` 输出的 epoch 秒），可以把某个 **数值字段**按时间画折线图。

```bash
sudo tcpdump -i any -nn -xx -s 0 'tcp' | \
  ./tcp_shark.py \
    --field v:0x338:0x2:u16be \
    --plot v \
    --plot-x absolute \
    --plot-out out.png \
    --require-hex
```

说明：

- `--plot v`：对字段 `v` 画线（可重复指定多个字段）
- 横轴：默认相对第一条包时间的秒数；用 `--plot-x absolute` 可改为真实时间（解析不到时间戳时退化为包序号时间）
- 需要 `matplotlib`（如果未安装会报错提示）

## 常见坑

- 没有加 `-x/-xx/-X/-XX`：将解析不到原始字节（`raw_len` 为 0）
- 偏移基于链路层：不同链路层（Linux cooked capture、VLAN、PPPoE 等）头部长度不同，偏移需要调整

#
sudo tcpdump -i eth0 udp and port 4730 -xx | ./tcp_shark.py --field  v:0x324:0x4:hex
sudo tcpdump -i eth0 udp and port 4730 -x | ./tcp_shark.py --field  v:0x316:0x4:hex