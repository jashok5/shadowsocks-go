# VLESS 与 Hysteria2 节点部署

## node-go 一键安装

部署命令仍按节点 ID 安装通用 node-go。VLESS REALITY 私钥可由脚本参数写入本机 `/opt/shadowsocks-node/config.yaml`：

```bash
curl -fsSL https://raw.githubusercontent.com/jashok5/shadowsocks-go/main/scripts/deploy_linux.sh | bash -s -- \
  --node-id 123 --api-url https://example.com --api-token '<api-token>' --panel-token '<panel-token>' \
  --vless-reality-private-key '<reality-private-key>'
```

脚本将配置文件权限设为 `0600`。命令行参数可能保留在 shell 历史或进程参数中，正式环境应避免共享终端账号，并在 shell history 中清理敏感命令。私钥只放入节点 `config.yaml`，不得填写到面板节点连接参数、订阅或客户端配置。

不是 Reality 节点时省略该参数。每个 REALITY 节点应使用匹配客户端公钥的节点私钥。

自更新合并配置时会保留已有的 `vless.reality.private_key`，并沿用配置文件权限；旧配置备份为 `config.yaml.bak`。此规则从包含该修复的更新器开始生效：旧版程序首次升级时仍运行旧更新逻辑，应先备份私钥，手动替换为修复版二进制并保留现有 `config.yaml`。

## ACME HTTP-01 自动证书

node-go 的通用证书管理为 ATP、VLESS TLS 和 Hysteria2 共用 ACME 缓存及 HTTP-01 挑战服务。申请/续签使用独立 TCP 80 入站，协议业务 listener 不承担 ACME 验证。

VLESS TCP + TLS、WebSocket + TLS、gRPC + TLS 及 Hysteria2 的节点连接配置应设置 `host=<证书域名>`，或显式设置 `acme_domain=<证书域名>`。域名必须指向节点公网地址；公网 TCP 80 应允许 ACME 验证请求到达 node-go。Hysteria2 的业务端口仍需单独开放 UDP；VLESS TCP 传输开放 TCP 业务端口。

首次签发时，相关协议 listener 会等待证书可用后再启动。证书续签在后台执行，不停止正式业务；VLESS TLS 握手和 Hysteria2 TLS 握手按需读取 autocert 当前证书。已有 ATP 有效证书缓存时继续沿用，不需要在每轮同步期间重新申请。

证书和 ACME 账户缓存默认位于 node-go 进程工作目录下 `data/acme`。systemd 工作目录是 `/opt/shadowsocks-node`，实际缓存目录为 `/opt/shadowsocks-node/data/acme`：

| 文件 | 内容 |
| --- | --- |
| `<域名>` | ECDSA 证书私钥与证书链，保存在同一个 PEM 文件中 |
| `<域名>+rsa` | RSA 证书私钥与证书链，保存在同一个 PEM 文件中 |
| `acme_account+key` | ACME 账户私钥；兼容读取旧文件 `acme_account.key` |

autocert 新建缓存目录权限为 `0700`、文件权限为 `0600`；已有目录权限不会自动收紧。相同证书域名在 VLESS TLS、Hysteria2、ATP 间切换可复用同一缓存，须保留工作目录和缓存文件；autocert 按握手支持的密钥算法选择证书，缺少所需算法版本时会另行申请。Reality 使用独立的 X25519 私钥，自身不申请 ACME 证书；仅运行过 Reality 的节点切换为 ATP 时，若无已有 ACME 缓存，仍需首次签发。

ATP 同样在加载有效缓存时启动共享 TCP 80 验证监听，并持续提供 HTTP-01 验证以支持后台续签。自更新不会清理 `data/acme`。若 TCP 80 被其他进程占用，node-go 无法启动该监听，证书准备会失败。

部署前检查：

```bash
ss -ltnp | grep ':80 '
systemctl status shadowsocks-node
journalctl -u shadowsocks-node -f
```

如果已有 Web 服务占用 80，部署前须释放该端口。当前实现直接绑定 TCP 80，未提供 ACME webroot/反向代理接入模式。

## 运行模式端口

| 节点模式 | ACME 验证 | 业务入站 |
| --- | --- | --- |
| VLESS TCP/TLS | TCP 80 | 节点配置 TCP 端口 |
| VLESS WebSocket + TLS | TCP 80 | 节点配置 TCP 端口 |
| VLESS gRPC + TLS | TCP 80 | 节点配置 TCP 端口 |
| Hysteria2，无混淆或 Salamander | TCP 80 | 节点配置 UDP/QUIC 端口 |
| VLESS Reality | 不申请证书 | 节点配置 TCP 端口 |

### Hysteria2 端口跳跃

管理员编辑表单中的 `server_ports` 只填写一个端口范围，例如 `20000-20100`。启用端口跳跃后不需要填写固定 `port`；node-go 只为范围内每个 UDP 端口创建监听 socket，并按请求到达的 socket 回发 QUIC 数据。node-go 仍兼容旧配置中的逗号分隔端口列表。sing-box 使用 `server_ports` 和可选 `hop_interval`，Shadowrocket 使用同一端口列表；客户端端口跳跃间隔至少为 5 秒，留空时 sing-box 默认 30 秒。

必须在云安全组和主机防火墙开放整个 UDP 端口范围。node-go 不会改写 iptables/nftables 规则，也不做端口 DNAT。范围内任一端口被其他进程占用时，整个 listener 启动/切换失败并保留旧 listener。配置范围最多 4096 个 UDP 端口。

`keep_alive_period` 是 sing-box 客户端 QUIC `keep_alive_period`，只影响客户端空闲连接保活，不是节点端心跳；node-go 当前使用 core 默认 QUIC keepalive 行为。Shadowrocket 分享 URI 使用 Hysteria2 端口列表格式，但该 URI 不携带 sing-box 专用的 `hop_interval` 和 `keep_alive_period` 参数。

端口跳跃、Gecko 混淆等模式仍需实际发布客户端和公网网络环境互通验收后，才可视为生产验收完成。
