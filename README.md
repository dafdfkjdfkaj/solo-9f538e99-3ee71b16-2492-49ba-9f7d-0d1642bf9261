# 遥测抓包台（Flask + UDP + PCAP）

遥测读数突然跳变时，网管可以在网页上点击“开始抓包”：系统**冻结点击瞬间滚动窗口中最近的 N 包**（标记前回看），再**收录之后到达的 M 包**（标记后），按实际接收顺序生成 Wireshark 可直接打开的 PCAP。支持多个抓包**重叠**，滚动留存、进行中抓包的报文正文与预留名额在同一个槽位池（共 S 槽）中共享；同一报文被多处引用时只占一个正文槽。

## 功能对照

| 需求 | 实现 |
| --- | --- |
| Flask 抓包页 | `app/web.py` + `app/templates/index.html` + `app/static/`，单页仪表盘，1s 轮询 |
| 可发送定长报文的本地 UDP 样例 | `app/sender.py`（`TLM1` 定长协议，含序号/时间戳/遥测读数/跳变点），CLI `scripts/udp_sender.py`，网页也可触发突发发送 |
| 接收端滚动保留最近 N 包 | `CaptureManager` 中 `deque` 滚动窗口，UDP 守护线程实时收包 |
| 点抓包留住 N 包、再收 M 包、按实收顺序出 PCAP | 创建时快照当前 N 个滚动报文（加引用钉住），随后每个到达报文按序计入该会话，满 M 即 `app/pcap.py` 生成 PCAP |
| N、M、总槽数开场设置 | 环境变量 `N_HISTORY` / `M_POST` / `SLOT_TOTAL`（启动时读取，改后重启生效） |
| 抓包可重叠 | 每次点击独立会话；所有进行中会话都收到同样的后续报文流 |
| 槽位共享、同一报文只占一槽 | 正文只存一份（`_bodies[pid]`），引用者集合 `_owners[pid]`（`rolling` + 各抓包 id）；滚动与多个重叠抓包共享同一 `Packet` 对象 |
| 历史不足 / 留不出整段空间则拒绝 | 准入条件：`滚动包数 >= N` 且 `已用 + 预留 + M <= S`；拒绝返回 409 + 原因码 `HISTORY_INSUFFICIENT` / `SLOTS_FULL`，拒绝不建会话，已受理抓包与滚动收包照常 |
| 网页显示已用和预留槽数 | 统计卡片 + 槽位堆叠条（已用/预留/空闲）+ 准入余量 |
| 下载 / 删除已完成抓包 | `GET /api/captures/<id>/pcap` 下载；`DELETE /api/captures/<id>` 删除记录与 PCAP；进行中禁删（409 `IN_PROGRESS`） |
| Docker Compose 启动 | `Dockerfile`（python:3.12-slim + Flask）+ `docker-compose.yml` |
| 值班员 UDP 自检按钮 | 网页“UDP 自检”面板 `POST /api/selfcheck`，每次等待时长可填；探测经本机 UDP 发到原收包端口 |

## 槽位记账口径

- **已用槽 `used`**：池中当前唯一报文正文数。正文在仍被滚动窗口或任一**进行中**抓包引用时保留；抓包完成、PCAP 封盘后释放该会话的正文引用（PCAP 字节本身是自包含交付物，下载/删除针对抓包记录）。
- **预留槽 `reserved`**：所有进行中抓包尚未收齐的后续包名额之和 `Σ(M − 已收)`。重叠抓包会共享同一个到达正文，但名额按会话保守累计。
- **准入**：新抓包的 N 个历史包已在滚动窗口中（计入 `used`），只需为 M 个未来包增加承诺，故检查 `used + reserved + M ≤ S`。该不变量在收包/完成/拒绝各事件后均成立（自测中有断言）。
- 建议配置 `S ≥ N + M`（单个抓包的峰值段长）；需要同时保留多个重叠抓包的预留时按 `S ≥ 当前 used + Σ 各会话剩余 M` 理解。

## UDP 自检（值班员链路探测）

网页“UDP 自检”面板填一个**每次等待时长**（ms，1–60000，默认由 `SELFCHECK_WAIT_MS` 设定），
点“执行 UDP 自检”。后台从进程内 socket 向**本机原收包端口**发一个 8 字节探测报文
（magic `TLMP` + 32 位 nonce），只有被**原 UDP 接收线程**真正读出、并交到
`CaptureManager.ingest` 的**槽位池入池点**（即将分配正文槽的位置）才算通过。

- **不计业务**：探测在入池点被识别后直接丢弃——不占正文槽、不进滚动窗口、
  不进入任何抓包/PCAP、不计入 `total_received`。单独计 `probe_received` 供排查。
- **三段时间**：`等待发包`（受理→实发）、`等待 UDP 读取`（实发→接收线程读出）、
  `等待入池`（读出→拿到池锁、到达入池点）。每段各自受“每次等待时长”约束。
- **只采信合规探测**：只有当探测在受理之后真正发出，且读出/入池都未超过各自截止时刻，
  本次才判为“通过”。超时后迟到的读出/入池会记录为 `late_*` 供诊断，但**不会**把失败翻成通过。
- **共用发包额度**：所有并发自检排队使用同一个发送额度，相邻两次**实发**至少间隔 1 秒
  （`MIN_SEND_GAP_S`）。排在额度前超时的自检不会占用发送名额，后面的自检照常发出。
- **到期区分阶段**：`timeout_stage` ∈ `send`（等待发包，探测尚未发出）、
  `read`（已发出但接收线程未读出）、`pool`（已读出但未走到入池点），网页分别为
  `超时 · 等待发包 / 等待 UDP 读取 / 等待入池`，并在对应耗时列标红。
- 页面每行展示各段耗时（`send_wait_ms / read_wait_ms / pool_wait_ms`）、总耗时，
  以及**本次采信的探测发出时刻**（`adopted_probe_sent_at`，仅通过时显示“已采信”）。

```bash
curl -s -X POST localhost:8080/api/selfcheck -H 'Content-Type: application/json' \
  -d '{"wait_ms":1000}'
curl -s localhost:8080/api/selfcheck | python3 -m json.tool
```

## 快速开始（Docker Compose）

```bash
docker compose up --build
# 网页：http://localhost:8080
# UDP：宿主机 9999/udp -> 容器 9999/udp
```

自定义参数（开场设置）：

```bash
N_HISTORY=8 M_POST=8 SLOT_TOTAL=64 WEB_PORT=8080 UDP_PORT=9999 \
  SELFCHECK_WAIT_MS=1000 docker compose up --build
```

### 发送样例报文

宿主机（需要 python3，仅用标准库）：

```bash
# 先发一批凑满 N=20 历史；网页点“开始抓包”；再发 M+ 包
python3 scripts/udp_sender.py --host 127.0.0.1 --port 9999 \
  --count 80 --interval 0.05 --size 128 --jump-at 40
```

容器内：

```bash
docker compose exec pcap-web python -m app.sender \
  --host 127.0.0.1 --port 9999 --count 80 --interval 0.05 --jump-at 40
```

或用 compose 自带的一次性发送服务（在 compose 网络内以服务名 `pcap-web` 寻址）：

```bash
docker compose --profile sender run --rm udp-sender \
  --count 120 --interval 0.05 --jump-at 60
```

网页上也有“发送样例报文”面板，可设置包数/间隔/定长/跳变点，后台线程突发发送，结果实时反映在统计中。

### 推荐人工演练路径（验证“跳变前后回看”）

1. `docker compose up --build`，打开 http://localhost:8080，确认顶部配置 N=20 / M=20 / S=200。
2. 用样例发送器先发 30 包（`--count 30`，跳变点可设 15），等滚动窗口显示 20/20。
3. 网页点 **● 开始抓包**（可连点两次制造两个重叠抓包）。
4. 再发 30 包（`--count 30 --jump-at 10`），等待抓包状态变为“已完成”。
5. 点“下载 PCAP”，用 Wireshark 打开；过滤器可用 `udp`，载荷为 `TLM1` 定长报文，序号连续，读数在跳变点突变。
6. （可选）在左侧“UDP 自检”填 1000 ms 点“执行 UDP 自检”，观察右侧“UDP 自检记录”：通过时显示三段耗时与“已采信”的探测发出时刻；重复点击可见第二行“等待发包”≈1 s（共用发包额度）。
7. 小槽位拒绝演练：`N_HISTORY=4 M_POST=4 SLOT_TOTAL=12` 启动，发 4 包后连点 3 次抓包——第 1、2 次受理（台账 8、12），第 3 次返回 409 `SLOTS_FULL`；此时继续发包，已受理的两个抓包照常完成。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 抓包页 |
| GET | `/api/config` | 启动配置 N/M/S/端口等 |
| GET | `/api/stats` | 全量状态：计数、槽位、滚动报文、抓包列表、最近拒绝 |
| POST | `/api/captures` | 发起抓包；成功 201，拒绝 409（`HISTORY_INSUFFICIENT` / `SLOTS_FULL`） |
| GET | `/api/captures` | 抓包列表（新→旧） |
| GET | `/api/captures/<id>` | 详情（含 history/post 序号） |
| GET | `/api/captures/<id>/pcap` | 下载 PCAP（未完成 409，不存在 404） |
| DELETE | `/api/captures/<id>` | 删除已完成抓包（进行中 409） |
| POST | `/api/sample/send` | 网页触发定长样例突发 `{count,interval_ms,size,jump_at}` |
| GET | `/api/sample/jobs` | 样例发送任务状态 |
| POST | `/api/selfcheck` | 发起 UDP 自检 `{wait_ms}`，202 受理并返回排队状态 |
| GET | `/api/selfcheck` | 全部自检记录（新→旧）+ 目标、最小发包间隔、排队数 |
| GET | `/api/selfcheck/<id>` | 单次自检详情（各段时刻与耗时） |
| GET | `/api/health` | 健康检查 |

## 本地自测

```bash
bash tests/run_selftest.sh
# 或指定解释器：PYTHON=/path/to/python bash tests/run_selftest.sh
```

`tests/selftest.py` 分三层：

- **Part 1 进程内**：历史不足拒绝、正常 N+M 顺序、重叠抓包正文共享（12 个会话引用只对应 6 份正文）、S=12 第三次重叠 `SLOTS_FULL`、拒绝后已受理抓包与滚动继续、删除。
- **Part 1b/1c 自检进程内**：探测在入池点被识别后不入槽/不进滚动/不计业务；探测夹在抓包中间不推进配额且不进入 PCAP；只有 `TLMP` magic 才算探测；真实 UDP 接收线程下“读到了但池锁被占、超时后才走到入池点”判为 `timeout/pool` 并记 `late_pool_at`，无监听端判为 `timeout/read`。
- **Part 2 端到端**：用随机端口启动真实 `python -m app.main` 子进程，经 HTTP + 真实 UDP 完成：空历史/半窗拒绝 → 双重叠受理 → 第三次满额拒绝 → 发 M 包双完成 → 下载 PCAP 并用内置解析器核对序号 `1..8` 与两抓包字节一致 → 删除/404/进行中禁删 → 新抓包段落序号 `[5..12]` → 网页样例任务 → 两次相近自检实发间隔 ≥1s 且各自通过 → 短预算自检在发包阶段超时且不占用额度 → 抓包进行中插入探测后 PCAP 帧序仍为纯业务 `[13..20]`。

## 实测结果（本交付环境，2026-12-04）

沙箱为 Debian 12 / Python 3.11.2，**无 docker 二进制与守护进程**；为运行自测，在 `/tmp/pcapvenv` 引导了 pip 并安装 Flask 3.1.3（与容器内 `python:3.12-slim` + `requirements.txt` 同一依赖约束）。

- `python -m py_compile app/*.py tests/selftest.py scripts/udp_sender.py`：全部通过。
- `node --check app/static/app.js`：通过；`docker-compose.yml` 经 PyYAML 解析通过。
- `bash tests/run_selftest.sh`（即 README 中文档化入口）：**101 项检查全部通过，0 失败**，退出码 0（其中新增自检相关 41 项）。关键结果：
  - 历史不足：0 包、2/4 包时 `POST /api/captures` 均返回 `409 HISTORY_INSUFFICIENT`；集齐 4 包后受理。
  - 重叠抓包：N=M=4、S=12 下连开 A、B 两个重叠抓包，台账 `used=4 reserved=8`；第三个抓包返回 `409 SLOTS_FULL`（明细 `used=4 reserved=8 need=4 S=12 headroom=0`），记录中只有 A、B。
  - 拒绝后行为：A、B 照常收满 M=4 并完成，PCAP 各 8 条记录、载荷序号严格为 `1..8`；随后继续收 3 包，滚动窗口正确滑动为 `[8,9,10,11]`，全程 `used+reserved ≤ S`。
  - 正文共享：S=16 场景两个完全重叠抓包在收到 2 个后续包时，会话引用合计 12 个报文出现，池中唯一正文仅 6 份；两个 PCAP 字节完全相同。
  - 生命周期：删除已完成抓包 `200`、重复删除/下载已删记录 `404`；删除进行中抓包 `409 IN_PROGRESS`；新抓包冻结当前滚动 `[5..8]` + 后续 `[9..12]`，PCAP 序号 `[5..12]`。
  - 网页样例端点 `POST /api/sample/send` → `202`，任务完成后累计实收 15 包、滚动仍为 N=4。
- **UDP 自检实测**（真实 `python -m app.main` 子进程 + 真实本机 UDP）：
  - 并发 3 次自检：各自 `passed`，三次实发 `sent_at` 相邻间隔 **1.0003 s / 1.0002 s**（≥1 s 约束成立），第三行 `send_wait_ms≈1996 ms`、`read_wait_ms≈0.3 ms`、`pool_wait_ms≈0.03 ms`，页面可见各段耗时。
  - 相近两次（同批提交）：第 1 次 `send_wait≈0.5 ms` 通过，第 2 次 `send_wait≈978 ms` 后通过，二者 `sent_at` 间隔 **1.0002 s**。
  - 超时后才走到入池：进程内用真实接收线程并把池锁占住 0.75 s，`wait_ms=300` 的自检在 `timeout_stage=pool` 判超时（`sent_at/read_at` 均已记录），释放池锁后该探测到达入池点，仅写 `late_pool_at`，`status` 保持 `timeout`、`adopted=false`，`total_received` 不变、`probe_received=1`。
  - 等待发包超时：5 个自检并发、第 3/4/5 个预算分别为 1500/1500/100 ms，排队中即 `timeout · 等待发包`（`sent_at=None`，未占用发送名额）；前两个仍按 1 s 间隔顺利通过。
  - 业务隔离：全程 `total_received` 只随业务样例包增加，自检前后的 `used_slots/reserved_slots/rolling_count` 不变；抓包进行中插入探测，下载 PCAP 帧序仍为纯业务 `[13..20]`（无 `TLMP` 帧）；`probe_received` 单独累计（超时未发出的探测不计）。
  - 一次真实 `python -m app.main` 组合演示（先收 4 包业务、再并发 3 次自检）：`#1 passed 0.58/0.22/0.02 ms`、`#2 passed 998.66/0.14/0.02 ms`、`#3 timeout · 等待发包 80 ms`；两次实发间隔 **1.001 s**；随后 `/api/stats` 为 `total_received=4, probe_received=2, rolling=4, used=4, reserved=0`（探测全部未进业务记账）。
- 真实规模冒烟（N=20/M=20/S=200，脚本 `/tmp/pcap-smoke/smoke_verify.py`）：先发 30 包（第 15 包起读数跳变），滚动正确保留 seq 11–30（`used=20`）；连开 A/B 两个重叠抓包（`used=20 reserved=40`）；再发 30 包（第 2 段第 10 包即 seq40 再次跳变），A/B 均在收满 20 包后完成，PCAP 各 40 帧。用独立的 **scapy 2.8.0 `rdpcap`** 解析下载的 PCAP：40 帧全部含 Ethernet/IP/UDP/Raw，UDP 目的端口正确；载荷序号严格为 `11..50`；遥测读数序列与跳变点完全吻合（11–14=25.00，15–30=98.76，31–39=25.00，40–50=98.76，标志位一致）；逐帧复核 IPv4 头校验和与 UDP 校验和全部正确；A/B 下载字节一致。`GET /`、`/static/app.js`、`/static/style.css` 均 200；`python3 scripts/udp_sender.py --help` 在系统 Python（仅标准库）下正常。

> 说明：以上端到端测试均以与容器 `CMD` 完全相同的入口 `python -m app.main` 在本机真实起进程、真实绑定 UDP 端口、真实 HTTP 调用完成；PCAP 经 scapy 独立解码验证，等价于 Wireshark 的解析路径。Docker Compose 的实际 `build/up` 因沙箱无容器运行时未能在此执行，需在装有 Docker 的环境按“快速开始”验证（配置与 Dockerfile 已静态核对）。

## 目录结构

```
.
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── scripts/udp_sender.py      # 宿主机样例发送 CLI 包装
├── tests/selftest.py          # 自测（单元 + HTTP/UDP 端到端）
├── tests/run_selftest.sh
├── app/
│   ├── config.py              # 启动配置（环境变量）
│   ├── pcap.py                # 手写 PCAP 封装/解析（Ethernet/IPv4/UDP + 校验和）
│   ├── sender.py               # 定长 TLM1 样例发送器 + CLI
│   ├── pool.py                # 槽位池 / 滚动窗口 / 抓包会话与准入
│   ├── selfcheck.py           # UDP 自检：发包额度、三段时钟、探测识别
│   ├── udp_receiver.py        # UDP 接收线程（IP_PKTINFO 取目的地址）
│   ├── web.py                  # Flask 路由与网页样例任务
│   ├── main.py                 # 入口：起 UDP 线程 + Flask
│   ├── templates/index.html
│   └── static/{style.css,app.js}
└── README.md
```

## 未完成项 / 限制

- 本构建沙箱内没有 Docker 守护进程（`docker` 命令不存在），因此 **Compose 未在本机实际构建/运行**；已用同版本 Python 3.11 + Flask 3.1 以与容器相同的入口 `python -m app.main` 完成全部端到端自测。`Dockerfile` 基于 `python:3.12-slim`，依赖仅 `Flask`，Compose 文件已通过 YAML 语法校验。
- PCAP 与抓包记录保存在进程内存中（槽位模型本身就是内存池），容器重启后记录清空；未做持久化卷/鉴权/多 worker（`app.run(threaded=True)` 单进程多线程，所有状态由 `RLock` 保护）。
- 网页为运维工具风格的单页，未做登录鉴权，请勿直接暴露到公网。
- 自检只验证“进程内原接收线程 → 入池点”这一条本机链路：探测经回环接口若被防火墙丢弃，会表现为 `超时 · 等待 UDP 读取`；它不验证宿主机到容器的 DNAT/端口映射（该链路由外部发包验证）。探测报文长度固定 8 字节（`TLMP` 头），不采用样例 `TLM1` 格式，也不会混入业务流。
- 自检记录与其他状态一样只在内存中保留最近 50 条，重启即清空；相邻实发间隔固定为 1 s（不可从网页调整），每次等待时长上限 60 s。
