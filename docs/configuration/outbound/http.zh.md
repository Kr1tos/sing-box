`http` 出站是一个 HTTP CONNECT 代理客户端

### 结构

```json
{
  "type": "http",
  "tag": "http-out",
  
  "server": "127.0.0.1",
  "server_port": 1080,
  "username": "sekai",
  "password": "admin",
  "path": "",
  "headers": {},
  "version": 0,
  "disable_version_fallback": false,
  "connect_udp_bind": false,
  "tls": {},

  ... // HTTP2 字段 / QUIC 字段
  ... // 拨号字段
}
```

### 字段

#### server

==必填==

服务器地址。

#### server_port

==必填==

服务器端口。

#### username

Basic 认证用户名。

#### password

Basic 认证密码。

#### path

HTTP 请求路径。

#### headers

HTTP 请求的额外标头。

#### version

!!! question "自 sing-box 1.15.0 起"

HTTP 版本。

可用值：`1`、`2`、`3`。

默认使用 `2`；设置了 `path` 或 `Host` 头时默认使用 `1`。

`path` 和 `Host` 头仅在 `1` 时可用。

当为 `3` 时，[HTTP2 字段](#http2-字段) 替换为 [QUIC 字段](#quic-字段)。

#### disable_version_fallback

!!! question "自 sing-box 1.15.0 起"

禁用自动回退到更低的 HTTP 版本。

#### connect_udp_bind

!!! question "自 sing-box 1.15.0 起"

使用绑定 UDP 代理（[draft-ietf-masque-connect-udp-listen](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/)）代理 UDP：每个 UDP 会话的所有目标共用一个隧道，而不是每个目标一个隧道。

如果服务器支持主机名注册（[draft-shkret-masque-bound-udp-ext](https://datatracker.ietf.org/doc/draft-shkret-masque-bound-udp-ext/)），域名目标由服务器解析。

#### tls

TLS 配置, 参阅 [TLS](/zh/configuration/shared/tls/#出站)。

### HTTP2 字段

!!! question "自 sing-box 1.15.0 起"

当 `version` 为 `2`（默认）时。

参阅 [HTTP2 字段](/zh/configuration/shared/http2/) 了解详情。

### QUIC 字段

!!! question "自 sing-box 1.15.0 起"

当 `version` 为 `3` 时。

参阅 [QUIC 字段](/zh/configuration/shared/quic/) 了解详情。

### 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
