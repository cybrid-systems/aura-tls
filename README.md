# aura-tls

Aura 的 TLS 客户端包：经 `aura_ext` 绑定系统 OpenSSL 3，纯 Aura 侧负责 socket 与传输语义。设计见 [aura#5701](https://github.com/cybrid-systems/aura/issues/5701)。

- 只做 TLS 客户端；服务端 TLS 不在范围内
- 默认校验证书链 + 主机名（DNS 与 IP SAN），支持自定义 CA、SNI、TLS 最低版本
- **内存 BIO**：TLS 记录由调用方喂入/取出，socket 仍走 `std/socket` 的 fiber 感知 `recv`，原生调用不阻塞 scheduler worker
- 传输形状与 aura-pg 的 `send`/`recv`/`close` 一致，`tls-upgrade` 可直接包一层

## 构建

需要 OpenSSL 3 开发头文件与库（Debian/Ubuntu：`libssl-dev`）。

```sh
AURA_INCLUDE=<aura>/include native/build.sh
# => native/libaura_tls_ext.so
```

应用的 `aura.toml`：

```toml
[allow-native]
aura-tls = true
```

运行时授予 `network,ffi`：

```sh
aura run --grant network,ffi main.aura
```

## 用法

```scheme
(require "aura-tls/tls" all:)

(tls-load)                    ; $AURA_TLS_EXT，默认 native/libaura_tls_ext.so

;; 1. std/socket 快捷连接：返回 transport
(define t (tls-connect "db.example.com" 5432 "db.example.com"
                       '((ca-file . "/etc/ssl/certs/ca-certificates.crt"))))
((cdr (assq 'send t)) (string->bytes "hello"))
(define reply ((cdr (assq 'recv t)) 5000))   ; bytes | 'timeout | #f
((cdr (assq 'close t)))
```

`tls-connect` 的选项：

| key | 默认 | 含义 |
|---|---|---|
| `verify` | `#t` | 校验证书链与主机名 |
| `ca-file` | 系统默认 | CA bundle 路径 |
| `ca-path` | 系统默认 | CA 目录 |
| `sni` | 连接主机名 | SNI 名；IP 主机不发送 SNI |
| `min-version` | OpenSSL 默认 | `'tls1_2`、`'tls1_3` 或 `12`、`13` |
| `timeout-ms` | 30000 | `tls-connect` 的 TCP/握手超时 |
| `handshake-timeout-ms` | 30000 | 握手总超时 |

### 包装已有传输

`tls-upgrade` 接受与 aura-pg 相同的传输 alist（`send` / `recv` / `close`），在它上面做 TLS 握手并返回同样形状的加密传输：

```scheme
(define raw (pg-tcp-transport host port 30000))  ; 或任何同形状传输
(define tls (tls-upgrade raw host '((ca-file . ca))))
;; 之后 send/recv/close 全走 TLS
```

返回值里额外带 `(session . handle)`，可用 `tls-version` / `tls-cipher` / `tls-peer-verified?` 查询。

### 低层会话

需要自己驱动 I/O 时：

```scheme
(define s (tls-client "db.example.com" '((ca-file . ca))))
(tls-feed s ciphertext)        ; 从 socket 读到的密文
(tls-handshake s)              ; 'done | 'need-read | 'need-write
(tls-drain s)                  ; 要写回 socket 的密文
(tls-write s "SELECT 1")       ; n | 'need-read | 'need-write
(tls-read s)                   ; bytes | 'need-read | 'need-write | 'closed
(tls-close s)
```

每次 `handshake`/`read`/`write` 后都要发送 `tls-drain` 的结果；遇到 `'need-read` 就读 socket 再 `tls-feed`。`tls-upgrade` 已封装该循环。

## 安全默认

- `verify` 默认 `#t`：链校验用系统信任库或显式 `ca-file`/`ca-path`，主机名用 `X509_VERIFY_PARAM_set1_host`（IP 用 `set1_ip_asc`）
- 失败时抛 `aura-tls: certificate verify failed: <X509 原因>`，不会降级成明文
- 只用 TLS 1.2/1.3（OpenSSL 默认下限；可显式提高）

## 测试

```sh
AURA=<aura> ./run-tests.sh
```

`run-tests.sh` 用 openssl 生成临时 CA + `localhost` 证书，起一个 Python TLS echo server，覆盖：验证成功、未受信 CA、主机名不匹配、`verify . #f`、TLS 1.3 下限、跨记录 100 KB 回显。

## 限制

- 无客户端证书、OCSP/CRL 主动拉取、TLS 1.0/1.1
- 无服务端 TLS
- `tls-load` 之后原生库不能热替换
