# Changelog

## 0.1.0（2026-12-07）

- 首个版本：OpenSSL 3 TLS 客户端，`aura_ext` 原生绑定 + 纯 Aura 传输层。
- 内存 BIO：socket 仍在 Aura，std/socket 的 fiber 感知 recv 不被阻塞；密文由调用方喂入/取出。
- 默认校验证书链与主机名（DNS + IP），支持 `ca-file` / `ca-path` / `sni` / `min-version`，可显式 `verify . #f`。
- `tls-upgrade` 直接包装 aura-pg 形状的 `send`/`recv`/`close` 传输；`tls-connect` 提供 std/socket 快捷连接。
