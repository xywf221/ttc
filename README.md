# TTC — TLS Transport Camouflage

一种带「流识别 + 握手伪装」的代理协议实现，包含本地客户端（SOCKS5 与 HTTP 代理共用同一个端口）和远端服务端。

- 客户端按目标端口白名单决定是否窥探，命中后解析 ClientHello 判断是否 TLS（支持 1.1 / 1.2 / 1.3，而不是只看端口）。
- 非 TLS 流量走 **full**：整条会话包在真实 TLS 里，认证方式类似 trojan。
- TLS 流量可以走两种伪装，服务端不终止 TLS，应用与真实站点之间仍是端到端握手：
  - **sni**：只替换 SNI。用户名、目标地址和原始 SNI 压缩成短 token，写成 `<user>.<token>.<mask>`；不新增任何扩展，扩展数量和类型与原始 ClientHello 完全一致。
  - **obfs**：把整个 ClientHello 用该用户的密钥加密，装进一个伪造的握手记录。
- 两种伪装都只处理第一个 ClientHello。**握手数据发完后立即取消改写/加密**，后续字节原样透传。
- 服务端按用户名选择独立密钥；sni 服务端把 SNI 还原成原始值后再转发，重建出的 ClientHello 与客户端原始字节一致，证书校验和 TLS transcript 不受影响。
- CLI 使用 Kong，日志使用 `log/slog`，客户端与服务端都支持 JSON 配置文件和多用户。

## 三种传输

| 模式 | 适用流量 | 外层形态 | 握手处理 | 握手之后 |
| --- | --- | --- | --- | --- |
| `full` | 非 TLS（HTTP、任意 TCP） | 到服务端的真实 TLS 1.2/1.3 | TLS 内发送 `用户名 + 认证/路由块` | 全部载荷继续在 TLS 内加密 |
| `sni` | TLS | 一条发往伪装域名子域的普通 TLS 记录 | SNI 换成 `<b32(user)>.<base32(AEAD)>.<mask>` | 原样透传，无额外一层加密 |
| `obfs` | TLS | 一个 body 为随机数据的 TLS handshake 记录 | `0x00 + 用户名 + 加密的 ClientHello` | 取消混淆，原样透传 |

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
  - 缓存命中会刷新 TTL；适用于 SOCKS5 和 HTTP CONNECT 的目标。

## mask_domain 是什么

sni 模式最终发出的 SNI 是：

```
<username>.<encrypted token>.<mask_domain>
```

`mask_domain` 不是真实目标，而是 token 挂靠的**伪装父域**。例如：

```
mfrxe.k5q2...7z.www.example.com
```

- 为什么要后缀：token 必须是一组合法的 DNS label；固定后缀让服务端知道从哪里切分，也让随机标签看起来像 CDN 的缓存子域，而不是一条孤立的随机域名。
- 两端必须一致：客户端用它拼接，服务端用同一个后缀剥离并切出 token。不一致时 sni 无法识别，会走 `fallback`。
- 它应该是一个解析到服务端的域名（最好是自己控制、配置了 wildcard DNS 的域），并让 `fallback` 真的提供这个域的证书与页面，才能抵御主动探测。
- 早期代码里叫 `decoy_sni`，容易被误解成“整条可见 SNI”；现在改名为 `mask_domain`（伪装域名后缀）。

## 多用户

服务端配置 `users`（JSON 对象），每个用户独立派生 AES-256-GCM 密钥。客户端在 JSON 里选择一个 `user`，服务端按用户名查密钥：

- `full`：用户名在 TLS 内部，外部不可见。
- `sni`：用户名作为 SNI 的第一个 label（base32 编码），对外可见，但只是普通子域标签；用户名本身不是密钥。
- `obfs`：用户名以 `1 字节长度 + 明文` 放在伪造 record 的 body 开头；混淆模式下可见。

用户名长度限制为 39 字节，因为 sni 模式要把它放进一个 63 字符的 DNS label。用户名或密码错误、未知用户都会导致 AEAD 校验失败，连接被拒绝或走 fallback。

多个用户共享一个服务端，但每个客户端进程只使用一个用户；需要同时代理多个身份时，启动多个客户端进程即可。

## 配置

命令行只接收一个参数：JSON 配置文件路径。

```sh
./ttc-client client.json
./ttc-server server.json
```

所有选项都在 JSON 里，CLI 没有其他业务参数；`--help` 仍由 Kong 提供。JSON 使用严格解析，未知字段会直接报错，避免拼写错误被忽略。时长字段写成 Go duration 字符串：`"10s"`、`"500ms"`。

### 客户端 JSON

```json
{
  "listen": "127.0.0.1:1080",
  "server": "203.0.113.10:443",
  "user": "alice",
  "password": "change-me",
  "mode": "auto",
  "tls_mode": "sni",
  "mask_domain": "www.example.com",
  "server_name": "localhost",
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
  "users": {
    "alice": "alice-secret",
    "bob": "bob-secret"
  },
  "cert": "",
  "key": "",
  "server_name": "localhost",
  "mask_domain": "www.example.com",
  "fallback": "127.0.0.1:8443",
  "timeout": "10s",
  "log_level": "info",
  "log_format": "text"
}
```

单用户也可以只写 `"password": "..."`（等价于一个名为 `default` 的用户）。`users` 非空时优先使用 `users`，否则使用 `password`。

## 构建

```sh
go build -o ttc-server ./cmd/ttc-server
go build -o ttc-client ./cmd/ttc-client
```

## 使用

只需要准备两个 JSON 文件，然后分别启动：

```sh
./ttc-server server.json
./ttc-client client.json
```

服务端未提供证书时会生成自签名证书并打印 SHA-256 指纹；客户端的 `pin` 就填这个值。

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
| `user` / `password` | 身份 |
| `listen` | 本地监听地址，同一个端口同时接受 SOCKS5 和 HTTP |
| `mode` | `auto` / `full` / `sni` / `obfs` |
| `tls_mode` | `auto` 遇到 TLS 时使用 `sni` 或 `obfs` |
| `mask_domain` | 伪装域名后缀，必须与服务端一致 |
| `timeout` / `sniff_timeout` | 拨号超时 / 嗅探等待 |
| `sniff_cache_size` / `sniff_cache_ttl` | 识别结果缓存容量 / 有效期；容量 0 关闭 |
| `sniff_ports` | `all` / `common` / `443,8443,...` |
| `pin` / `insecure` | `full` 隧道证书固定 / 跳过校验 |
| `server_name` | `full` 隧道的 TLS 名称 |
| `log_level` / `log_format` | 日志级别 / 格式 |

### 服务端字段

| 字段 | 说明 |
| --- | --- |
| `listen` | 监听地址 |
| `users` | `{"name": "password"}`；为空时使用 `password` 创建 `default` 用户 |
| `password` | 单用户密码 |
| `cert` / `key` | 证书与私钥；为空时自动生成自签名证书 |
| `server_name` | 自签名证书使用的名称 |
| `mask_domain` | 伪装域名后缀，必须与客户端一致 |
| `fallback` | 未认证 ClientHello 的转发目标 |
| `timeout` | 拨号超时 |
| `log_level` / `log_format` | 日志级别 / 格式 |

## 协议要点

- 每个用户独立密钥：`SHA-256("ttc-v1|" + password)`，AES-256-GCM。
- 认证/路由块 `Setup`：

  ```
  "TTC1" | mode(1) | flags(1) | ATYP+addr | port(2) | ts(8) | helloLen(3) | hello
  ```

  整个块用该用户的密钥加密，时间戳允许 ±300 秒。
- `full`：ALPN 固定为 `ttc-full/1`；TLS 应用数据最前面是
  `"TTC1" | userLen(1) | user | blobLen(2) | 密文`。
- `sni`：可见 SNI 形如 `<b32(user)>.<b32 标签...>.<mask>`；token 标签是
  `base32(AES-GCM(目标地址, 时间戳, 原始 SNI, 标志位))`。服务端先由第一个 label 找到用户密钥，再解密 token，然后用原始 SNI 重建 ClientHello 并转发。不引入任何私有扩展。
- `obfs`：record type 仍为 `22`，body 为
  `0x00 | userLen(1) | user | 密文`，长度字段同步调整；body 无法被解析成合法 ClientHello。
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
- `sni` / `obfs` 首帧构造：可见 SNI 挂靠 mask_domain、原始 hello 可完整还原。
- 多用户：`alice` 走 sni、`bob` 走 obfs、`alice` 走 full，未知用户被拒绝。
- HTTP CONNECT 在非白名单端口仍会嗅探并走 sni；SOCKS 在同样端口走 full。
- 端到端 TLS 1.2 / 1.3、SOCKS5、HTTP CONNECT、absolute-form 请求。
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
cmd/ttc-client        Kong CLI、JSON 配置、本地代理入口
cmd/ttc-server        Kong CLI、JSON 配置、多用户入口
internal/hello        ClientHello 解析 / 重组 / 版本识别
internal/wire         Setup 块、SNI token、用户前缀、AEAD
internal/client       SOCKS5、HTTP、流识别、传输选择
internal/server       三种入站流的识别、按用户解密与转发
internal/relay        双向复制与半关闭
internal/config       JSON 严格解析与 duration 类型
internal/logging      slog 初始化（text / json）
internal/e2e          端到端测试
```

## 限制与注意事项

- 仅支持 TCP；UDP / QUIC 不在此实现范围内。
- 本地端口只支持 SOCKS5（首字节 `0x05`）和 HTTP（大写方法名）；SOCKS4、SOCKS4a 不支持。
- 第一个 ClientHello 必须完整落在单个 TLS record 内，否则自动降级到 `full`。
- `sni` 的 token 受 DNS 名 253 字节限制；目标域名和原始 SNI 都很长时放不下，会自动降级到 `obfs`。
- `sni` 的用户名最长 39 字节；服务端启动时会拒绝更长的名字。
- 用户名在 `sni` / `obfs` 下对外可见，在 `full` 下不可见。
- `sni` 的可见形式是 `<随机标签>.<mask_domain>`，伪装域最好配置 wildcard DNS 指向服务端，配合 `fallback` 才能让主动探测看到正常站点。
- 没有重放缓存，只靠 ±300 秒时间窗和随机 GCM nonce；密钥泄露等同于开放代理。
- `full` 模式必须通过 `pin` 或受信任证书校验服务端，否则无法发现中间人。
- 本项目用于授权环境下的网络协议研究与测试。
