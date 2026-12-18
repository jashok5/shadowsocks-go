# Hysteria2 官方 Core Spike / 正式 Driver 记录

## 固定版本

- Module：`github.com/apernet/hysteria/core/v2`
- Version：`v2.14.1`
- License：MIT
- Go directive：`1.26.0`；node-go 使用 Go `1.26.4`
- 核心 API：`server.NewServer`、`Authenticator`、`TrafficLogger`、`Outbound`、`RequestInfo`

依赖固定在 node-go `go.mod` / `go.sum`。Spike 实现位于 `internal/runtime/hysteria2_spike.go`，未在 `bootstrap.BuildRuntime` 注册，不会开放 sort 17 生产监听。

## 已验证

- 官方 core `client` 与 `server` 在本机通过 TLS/QUIC 建立连接。
- 本地 TCP echo 和 UDP echo 均成功，覆盖 Hysteria2 HTTP/3 TCP 流与 QUIC Datagram 代理路径。
- 测试客户端 token 映射为稳定的十进制数据库用户 ID；未知 token 被认证拒绝，重复 token 在用户快照校验阶段拒绝。
- TCP/UDP 双向 payload 会进入 `TrafficLogger`。core 契约中的 Tx 是服务端发往代理目标，Rx 是代理目标发回服务端，与 node-go 的用户上传/下载计量方向对应。
- Linux amd64、arm64 交叉编译 `go test -c ./internal/runtime` 均通过（CGO_ENABLED=0）。
- 停服调用 core `Server.Close()` 并等待 `Serve()` 退出；节点级 UDP socket 由 core 关闭。

## 核心 API 边界及后续实现要求

- 官方 core server API 不包含 Salamander obfuscation，客户端 core API 同样不含 obfs。当前不能支持面板已可生成的 Salamander 配置；要么选择兼容实现并补实际客户端互通，要么在订阅和节点配置处明确拒绝 Salamander。不能只在配置中保存口令。
- `Authenticator` 仅在认证时返回 auth ID，不提供已认证连接的撤销句柄。用户删除、禁用、凭据轮换时，`TrafficLogger` 可在下一次计量回调返回 false 使连接关闭，但无法通过公开 API 立即关闭该用户所有空闲存量连接。正式 driver 需要定义并测试最大撤权延迟；不得宣称即时撤权。
- 官方 `TrafficLogger` 在代理数据通道内对每次读写计量，可据此实施按 auth ID 的用户限速及额度断开；TCP/UDP 的 Tx/Rx 都必须经过用户策略，并验证并发共享 limiter、取消和 quota 边界。UDP datagram 的 limiter 等待不能阻塞不可取消的 QUIC 事件处理线程；现有 Spike 只用于 API 验证，不是生产限速实现。
- `server.Config.TLSConfig` 支持证书和 `GetCertificate`。证书轮换应使用线程安全的 `GetCertificate` 供应证书或有序 listener 替换；本版本 `NewServer` 创建时构造 TLS config，直接修改原始 `Certificates` 切片不能视为热更新。
- `MasqHandler` 可提供 HTTP/3 伪装处理器；基础服务需明确选择返回策略及资源限制。
- core 公共 API 没有公开动态更换 Authenticator / TrafficLogger 的配置方法。正式 driver 必须让这些接口引用原子可更新的策略快照，并通过 reload 失败回滚测试，不要重启时丢失计量累计量。
- 本 Spike 的 limiter hook 用于说明 API 位置，尚不作为性能或可靠性验收结果；尚未覆盖客户端真实 sing-box、Salamander、长时间吞吐、并发限速、Quota、撤权和生产 UDP 网络环境。

## 依赖构建检查

运行：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c ./internal/runtime -o /tmp/node-runtime-amd64.test
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c ./internal/runtime -o /tmp/node-runtime-arm64.test
```

官方 core module 为 MIT。完整传递依赖和各依赖许可证需在正式 driver 依赖审计时通过 `go list -m all` 与许可证扫描保存；Spike 依赖引入了独立 `github.com/apernet/quic-go` fork，需纳入升级和安全公告跟踪。
