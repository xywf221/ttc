# TTC — TLS Transport Camouflage

一种带「流识别 + 握手伪装」的代理协议实现，包含本地客户端（SOCKS5 与 HTTP 代理共用同一个端口）和远端服务端。SOCKS5 支持 TCP CONNECT 和 UDP ASSOCIATE，UDP 通过 full 隧道转发，可用于 QUIC。

- 客户端按目标端口白名单决定是否窥探，命中后解析 ClientHello 判断是否 TLS（支持 1.1 / 1.2 / 1.3，而不是只看端口）。
- 非 TLS 流量走 **full**：整条会话包在真实 TLS 里；setup 通过后服务端先连接目标再发确认，full 路径只在确认后报告本地连接成功。
- TLS 流量可以走两种伪装，服务端不终止 TLS，应用与真实站点之间仍是端到端握手：
  - **sni**：只替换 SNI。目标地址和原始 SNI 压缩成短 token，写成 `<token>.<mask>`；不新增任何扩展，扩展数量和类型与原始 ClientHello 完全一致。
  - **obfs**：把整个 ClientHello 用密码派生的密钥加密，装进一个伪造的握手记录。
- 两种伪装都只处理第一个 ClientHello。**握手数据发完后立即取消改写/加密**，后续字节原样透传。
- 服务端使用共享密码解密；sni 服务端把 SNI 还原成原始值后再转发，重建出的 ClientHello 与客户端原始字节一致，证书校验和 TLS transcript 不受影响。
- CLI 使用 Kong，日志使用 `log/slog`，客户端与服务端都支持 JSON 配置文件。认证模型与 trojan 一致：只有一个共享密码，没有用户名。

## 三种传输

| 模式 | 适用流量 | 外层形态 | 握手处理 | 握手之后 |
| --- | --- | --- | --- | --- |
| `full` | 非 TLS（HTTP、任意 TCP） | 到服务端的真实 TLS 1.2/1.3，ALPN 为 `http/1.1` | TLS 内发送 v2 认证/路由块，服务端连接目标后回确认 | 全部载荷继续在 TLS 内加密 |
| `sni` | TLS | 一条发往伪装域名子域的普通 TLS 记录 | SNI 换成 `<base32(AEAD)>.<mask>` | 原样透传，无额外一层加密 |
| `obfs` | TLS | 一个 body 为随机数据的 TLS handshake 记录 | `0x00 + 加密的 ClientHello` | 取消混淆，原样透传 |

客户端只监听一个地址（JSON 的 `listen`），SOCKS5 和 HTTP 通过第一个字节区分：

```
0x05        ──> SOCKS5
'A' – 'Z'   ──> HTTP（CONNECT 或 absolute-form）
```

`auto`（默认）的传输选择：

```
HTTP absolute-form  ──> full（明确不是 TLS，不嗅探、不等待）
HTTP CONNECT        ──> 必定嗅探（客户端明确要隧道，通常是 HTTPS，忽略端口白名单）
SOCKS5              ──> 目标端口在 sniff_ports 白名单里才嗅探

嗅探结果：
├─ 不是 ClientHello / 解析失败 / 超时 ──> full
└─ 是 ClientHello
   ├─ 版本不是 TLS 1.1 / 1.2 / 1.3 ──> full
   └─ TLS 1.1 / 1.2 / 1.3 ──> tls_mode 指定的 sni 或 obfs
```

HTTP 代理在这里确实有优势：`CONNECT` 本身就是隧道语义，客户端不需要依赖端口猜测；普通 `http://` 请求走 absolute-form，直接就能确定不是 TLS。SOCKS5 没有这种提示，所以只能用端口白名单控制嗅探开销。

## TLS 识别

- 支持 **TLS 1.1、1.2、1.3**。判定同时看 ClientHello 的 `legacy_version` 和 `supported_versions` 扩展（`0x002b`）：1.1=`0x0302`，1.2=`0x0303`，1.3=`0x0304`。TLS 1.0 及更早的流量仍可代理，但会走 `full`。
- 记录层只接受 `0x0301`–`0x0303`，因此 TLS 1.3 的 `0x0301` 初始记录、TLS 1.1/1.2 的记录都能识别。
- **端口白名单**：`sniff_ports` 接受三种值：
  - `all`：所有端口都 sniff。
  - `common`（默认）：只 sniff 内置的常用 HTTPS/TLS 端口（443、465、636、853、993、995、2053、2083、2087、2096、4443、5061、7443、8443、8883、9443、10443）。
  - `443,8443,12345`：自定义逗号分隔列表。
- 不在白名单里的端口直接走 `full`，不会产生 sniff 等待；TLS 跑在非标准端口时用 `"sniff_ports": "all"` 或把端口加进列表。
- 强制 `"mode": "sni"` / `"mode": "obfs"` 时不做端口判断；若首帧不是受支持的 ClientHello，仍会降级到 `full`。
- `sniff_timeout`（默认 500ms）控制等待首条 TLS record 的时间。
- **识别缓存**：`sniff_cache_size`（默认 1024，0 关闭）按目标 `host:port` 记录结果，`sniff_cache_ttl`（默认 `10m`）控制有效期，LRU 淘汰：
  - 命中 TLS：SOCKS 路径跳过端口白名单判断，但仍然读取 ClientHello 来构造 sni/obfs 首帧；读取失败会删除缓存并降级 `full`。
  - 明确非 TLS（读到 5 字节且不是 TLS）：SOCKS 路径下次直接 `full`，不再等 `sniff_timeout`。
  - 超时 / 半条 record 不缓存，避免把慢客户端误判成非 TLS。
  - HTTP CONNECT 始终嗅探（需要 ClientHello 才能构造首帧），但会把结果写进缓存，供后续 SOCKS 连接使用。
  - TTL 从最近一次分类结果写入计算；读取命中只刷新 LRU 次序。适用于 SOCKS5 和 HTTP CONNECT 的目标。

## server_name 是什么

`server_name` 是 full 隧道的服务器身份：客户端外层 TLS 的 SNI/证书校验名，服务端也用它识别 full 握手。它应与服务端证书的域名匹配。

`sni_mask` 单独控制 sni 伪装的可见 SNI 后缀，格式为 `<加密 token>.<sni_mask>`，例如：

```
k5q2...7z.www.example.com
```

- `sni_mask` 必须匹配服务端 `masks` 中的一项；为空时客户端默认使用 `server_name`，服务端 `masks` 为空时默认接受 `server_name`。
- 分开这两个名称后，轮换 SNI mask 不会改变 full TLS 的证书身份，也不会误把 full 请求送进 fallback。
- mask 应是自己控制且解析到服务端的域名。它不会自动让服务端变成真实网站；主动探测防护取决于真实证书、合理的 HTTP 响应和非 TTC 流量的 fallback。

## 单密码

客户端和服务端共享一个 `password` 字段，它实际上是 PSK，不是适合人类记忆的口令。sni / obfs / full 使用 **HKDF-SHA256 派生的不同子密钥**（`ttc-v2/sni`、`ttc-v2/obfs`、`ttc-v2/full`）。

> 必须使用密码管理器生成的高熵随机值，建议至少 128 bit（例如 `openssl rand -hex 32`）。sni/obfs 的可见密文可被用于离线猜测；SHA-256 + HKDF 不会提高弱口令的猜测成本。不要使用示例值或人类可记忆密码。

- `full`：PSK 派生的 setup 块在 TLS 内部，外部不可见。
- `sni`：token 用 sni 子密钥加密，SNI 只有 token label 和 `sni_mask`，不携带用户名。
- `obfs`：整个 ClientHello 用 obfs 子密钥加密，body 只有 `0x00` 标记和密文。
- 服务端可以配置 `passwords` 列表做密码轮换（仍然没有用户名）：逐个尝试解密，客户端只填当前使用的 `password`。

没有按用户区分的日志、流量统计或单独吊销；换密码会影响所有客户端。单进程服务端会把已接受的 token 记到其时间戳失效为止；默认 65536 条缓存（可通过 `replay_cache_size` 调整）满时拒绝新 setup 而不是淘汰仍有效记录。多实例间不共享重放状态，因此不能保证跨节点防重放。

## 配置

命令行只有一个二进制，用 Kong 子命令区分角色，参数是 JSON 配置文件路径：

```sh
./ttc client client.json
./ttc server server.json
```

所有选项都在 JSON 里，CLI 没有其他业务参数；`ttc --help` 和 `ttc <command> --help` 仍由 Kong 提供。JSON 使用严格解析，未知字段会直接报错，避免拼写错误被忽略。时长字段写成 Go duration 字符串：`"10s"`、`"500ms"`。

### 客户端 JSON

```json
{
  "listen": "127.0.0.1:1080",
  "server": "203.0.113.10:443",
  "password": "REPLACE_WITH_RANDOM_64_HEX_CHAR_SECRET",
  "mode": "auto",
  "tls_mode": "sni",
  "server_name": "www.example.com",
  "sni_mask": "cdn.example.com",
  "pin": "3f2a...",
  "insecure": false,
  "timeout": "10s",
  "sniff_ports": "common",
  "sniff_timeout": "500ms",
  "sniff_cache_size": 1024,
  "sniff_cache_ttl": "10m",
  "log_level": "info",
  "log_format": "text"
}
```

`"listen"` 不能为空；客户端只监听这一个地址。

### 服务端 JSON

```json
{
  "listen": ":443",
  "password": "REPLACE_WITH_RANDOM_64_HEX_CHAR_SECRET",
  "cert": "",
  "key": "",
  "server_name": "www.example.com",
  "masks": ["cdn.example.com"],
  "fallback": "127.0.0.1:8443",
  "timeout": "10s",
  "log_level": "info",
  "log_format": "text"
}
```

## 构建

```sh
go build -o ttc ./cmd/ttc
```

## 使用

只需要准备两个 JSON 文件，然后分别启动：

```sh
./ttc server server.json
./ttc client client.json
```

服务端未提供证书时会生成自签名开发证书并打印 SHA-256 指纹；客户端可用 `pin` 校验。自签证书无法伪装成公开网站证书，生产环境和抗主动探测场景应配置真实证书与私钥。

测试：

```sh
curl -x socks5h://127.0.0.1:1080 https://example.com
curl -x http://127.0.0.1:1080    https://example.com
curl -x http://127.0.0.1:1080    http://example.com
```

### 客户端字段

| 字段 | 说明 |
| --- | --- |
| `server` | 远端 TTC 地址 |
| `password` | 共享密码 |
| `listen` | 本地监听地址，同一个端口同时接受 SOCKS5 和 HTTP |
| `mode` | `auto` / `full` / `sni` / `obfs` |
| `tls_mode` | `auto` 遇到 TLS 时使用 `sni` 或 `obfs` |
| `server_name` | `full` 外层 TLS SNI/证书名；应与服务端证书匹配 |
| `sni_mask` | `sni` 可见 SNI 的后缀；为空时使用 `server_name`，需匹配服务端 `masks` |
| `timeout` / `sniff_timeout` | 拨号超时 / 嗅探等待 |
| `sniff_cache_size` / `sniff_cache_ttl` | 识别结果缓存容量 / 有效期；容量 0 关闭 |
| `sniff_ports` | `all` / `common` / `443,8443,...` |
| `pin` / `insecure` | `full` 隧道证书固定 / 跳过校验 |
| `log_level` / `log_format` | 日志级别 / 格式 |

### 服务端字段

| 字段 | 说明 |
| --- | --- |
| `listen` | 监听地址 |
| `password` | 共享密码，客户端必须一致 |
| `passwords` | 可选密码列表；设置后忽略 `password`，服务端逐个尝试解密 |
| `cert` / `key` | 证书与私钥；为空时自动生成自签名证书 |
| `server_name` | full TLS 握手的服务器名，必须匹配证书；服务端用它识别 full 路由 |
| `masks` | 可选 sni 后缀列表，用于轮换；客户端 `sni_mask` 必须在列表内；为空时使用 `server_name` |
| `fallback` | 未认证 ClientHello 的转发目标（应为本地 TLS 服务） |
| `replay_cache_size` | 重放缓存容量；0 使用默认 65536；满时拒绝新 setup，不淘汰有效记录 |
| `timeout` | 拨号超时 |
| `log_level` / `log_format` | 日志级别 / 格式 |

## 协议要点

- 协议版本为 **TTC2**，本次 wire 格式与密钥域均不兼容旧版本；客户端和服务端必须同步升级。共享密钥：`SHA-256("ttc-v2|" + password)` 作为主密钥，再用 HKDF-SHA256 派生 sni/obfs/full 三个子密钥，AES-256-GCM。该快速派生只适用于高熵随机 PSK，不适用于人类口令。
- 认证/路由块 `Setup`：

  ```
  "TTC2" | mode(1) | ATYP+addr | port(2) | ts(8) | helloLen(3) | hello | padLen(2) | pad
  ```

  整个块用 full 子密钥加密，时间戳允许 ±300 秒；服务端保留每个密文哈希直到该 token 不再有效，缓存满时 fail-closed。随机 padding 让 setup 长度不固定。
- `full`：外层 TLS 的 ALPN 是普通的 `http/1.1`；服务端用 `SNI == server_name` 识别 full 握手。TLS 内先有一个可正常复用的 HTTP/1.1 cover 请求/响应，随后客户端发送加密 setup，格式为 `"TTC2" | blobLen(2) | 密文`。服务端验证 setup 并成功连接目标后发送 `TTC2-READY`；目标连接失败或认证失败时客户端不会报告 full 建立成功。此 cover 只是通用静态页，不等同于真实网站，真实证书和非 TTC fallback 仍需自行配置。
- `sni`：可见 SNI 形如 `<b32 标签...>.<sni_mask>`；token 标签长度随机拆分，避免固定 63 字符分段。token 标签是
  `base32(AES-GCM(目标地址, 时间戳, 原始 SNI, 标志位, 随机 padding))`。服务端用共享密钥解密 token，然后用原始 SNI 重建 ClientHello 并转发。不引入任何私有扩展。
- `obfs`：record type 仍为 `22`，body 为
  `0x00 | 密文`，长度字段同步调整；body 无法被解析成合法 ClientHello。
- `udp`：SOCKS5 UDP ASSOCIATE 按 RFC 1928 的 `RSV | FRAG | ATYP | address | port | data` 格式解析，当前只接受 `FRAG=0`。每个目标复用一条 full 隧道，最多 128 个目标且空闲 2 分钟回收；内部按 `uint16 len + data` 分帧后由服务端还原为 UDP。它可承载 QUIC，但底层是 TCP，会有队头阻塞，不适合对时延敏感的通用 UDP。
- sni 客户端在发送前会做一次「还原自检」：用 token 里的信息重建 ClientHello，必须与原始字节完全相等，否则自动降级到 obfs 或 full。

## 测试

```sh
go test -race ./...
```

覆盖：

- ClientHello 解析 / 重建的逐字节一致性、SNI 替换、无扩展块的还原。
- JSON 配置严格解析、duration 字符串解析。
- sniff 缓存：LRU 淘汰、TTL 过期、关闭模式；CONNECT 识别后 SOCKS 可绕过端口白名单。
- TLS 版本识别：1.1 / 1.2 / 1.3 通过，1.0 降级；端口白名单 `all` / `common` / 自定义列表。
- `sni` / `obfs` 首帧构造：可见 SNI 挂靠 sni_mask、标签长度随机、原始 hello 可完整还原。
- 单 PSK 认证：正确密钥可通过，错误密钥在 full setup 确认前被拒绝；密码列表轮换、多 mask、跨 SNI mask/full 身份测试、重放容量耗尽和重放窗口测试。
- HTTP CONNECT 在非白名单端口仍会嗅探并走 sni；SOCKS 在同样端口走 full。
- 端到端 TLS 1.2 / 1.3、SOCKS5 TCP CONNECT / UDP ASSOCIATE、HTTP CONNECT、absolute-form 请求。
- 错误密码被服务端拒绝。

## 性能

```sh
go test -run '^$' -bench 'Benchmark(TLSDirect|TLSThroughSNI|TLSThroughFull|AutoNoCache|AutoCache|Handshake)' -benchtime=1s ./internal/e2e
```

本机参考值（i9-14900T、loopback、单流、1 MiB keep-alive 传输，3 次中位数）：

| 路径 | 吞吐 | 新连接握手 |
| --- | --- | --- |
| 直连 TLS | ~3.0 GB/s | ~1.34 ms |
| TTC `sni`（单层 TLS） | ~1.75 GB/s | ~1.93 ms |
| TTC `full`（TLS over TLS） | ~0.89 GB/s | ~2.67 ms |
| `auto` + 缓存命中（sni） | ~1.5–1.8 GB/s | — |
| `auto` 无缓存（full） | ~0.7–0.9 GB/s | — |

- 避免 TLS over TLS 后，1 MiB 传输约快 **2 倍**，新连接少一次外层 TLS 握手（约 **0.7 ms**）。
- 缓存命中本身约 **36 ns**，可以忽略；它的价值是让非白名单端口的 TLS 目标从 `full` 切到 `sni`。
- 数字会随 CPU、内核、TLS 实现变化；`full` 的吞吐还受服务端 CPU 影响。

## 目录

```
cmd/ttc                Kong CLI、JSON 配置、client / server 子命令
internal/hello        ClientHello 解析 / 重组 / 版本识别
internal/wire         Setup 块、SNI token、AEAD
internal/client       SOCKS5、HTTP、UDP、流识别、传输选择
internal/server       三种入站流的识别、解密与转发
internal/cover        full 隧道握手后的普通 HTTP 前导
internal/udp          UDP 数据报分帧
internal/relay        双向复制与半关闭
internal/config       JSON 严格解析与 duration 类型
internal/logging      slog 初始化（text / json）
internal/e2e          端到端测试
```

## 限制与注意事项

- 支持 SOCKS5 TCP CONNECT 和 UDP ASSOCIATE；QUIC 需要客户端通过 SOCKS UDP 使用。HTTP 代理仍只支持 TCP CONNECT / absolute-form。
- 本地端口只支持 SOCKS5（首字节 `0x05`）和 HTTP（大写方法名）；SOCKS4、SOCKS4a 不支持。
- 第一个 ClientHello 必须完整落在单个 TLS record 内，否则自动降级到 `full`。
- `sni` 的 token 受 DNS 名 253 字节限制；目标域名和原始 SNI 都很长时放不下，会自动降级到 `obfs`。
- 只有一个共享密码：没有按用户区分的日志、统计和吊销；换密码会影响所有客户端。
- `sni` 的可见形式是 `<随机标签>.<sni_mask>`。`fallback` 只处理非 full 的未知 ClientHello；full 的 `server_name` 路径由本地 cover 页面应答。当前 cover 是通用静态页，不是你的真实网站，默认自签证书尤其容易被探测识别。
- 单机默认最多缓存 65536 个仍有效的密文重放标记（`replay_cache_size` 可调），容量满时拒绝新 setup；多实例不共享此状态。认证密钥泄露等同于开放代理。
- `full` 模式必须通过 `pin` 或受信任证书校验服务端，否则无法发现中间人。
- SNI/obfs 模式必须先向本地应用报告 CONNECT 成功，应用才会发送供嗅探的 ClientHello；后续失败只能关闭隧道。确定使用 full 时则等待远端认证和目标连接确认，再回复 SOCKS 成功 / HTTP 200。UDP ASSOCIATE 的成功仅代表本地 UDP relay 已建立，不保证每个远端目标可达。
- 本地 SOCKS/HTTP 没有用户名密码认证，不要把 listener 直接暴露到不受信任网络；UDP 来源被限制为控制连接的对端 IP 和首个有效数据报的端口。
- 本项目用于授权环境下的网络协议研究与测试。
