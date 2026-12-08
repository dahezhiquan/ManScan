# ManScan 本地 goimpacket 补丁

基线为项目已经使用的 `github.com/Mzack9999/goimpacket`
`v0.0.0-20260422121140-7085336a0415`，从本机 Go 模块缓存复制，无版本升级。
依赖统一存放于 `server/third_party/goimpacket/`，与现有 naabu 本地依赖并列。
根目录 `go.mod` 通过 `replace` 引用本目录，正常构建扫描器即可应用补丁。

保留原版 `pkg/`、`internal/` 中的非测试 Go 源码、嵌入资源
`pkg/remcomsvc/remcomsvc.exe`、模块文件及许可证；不引入上游命令工具、
安装脚本、测试或环境示例。`SOURCE_FILES.sha256` 记录复制文件的原始校验值，
其中只有下述 `conn.go` 的内容相对于基线发生变化。

## 修复内容

- `pkg/third_party/smb2/conn.go`：在读取 session 字段和 `NextCommand`
  前校验整个明文响应（包含 SMB3 解密结果）。要求完整的 64 字节 SMB2 报文头、
  正确协议标识和结构长度，以及按 8 字节对齐、至少跨过当前头部、且留下完整
  下一个头部的非零复合偏移。先验证所有子报文，再交付任何响应，避免坏尾部
  导致前面的请求被误判为成功。异常响应返回 `InvalidResponseError`，关闭
  连接并唤醒等待请求、停止发送协程，避免后台 panic 终止扫描进程。
- `pkg/third_party/smb2/conn_bounds_test.go`：通过 `net.Pipe` 验证实际后台
  接收协程，覆盖握手、会话及 AES-GCM 加密模式下的空/短报文、无效头部、
  越界/未对齐/落入头部的偏移和异常尾部，以及正常单报文、复合报文。
  同时验证公开 `DialContext` 能收到异常响应错误而不会挂起。

## 定向验证

从 ManScan 仓库根目录执行：

```bash
go test -race github.com/Mzack9999/goimpacket/pkg/third_party/smb2 -run 'TestReceiver|TestDialReturnsMalformedResponseError' -count=1
go test ./pkg/js/libs/smb ./pkg/js/libs/smbsession ./pkg/js/libs/dcerpc
go build -o /tmp/manscan-smb-fixed ./cmd/nuclei
```

回归测试在原版 `conn.go` 上可复现
`slice bounds out of range [:24] with capacity 0`。测试仅使用内存连接和虚构
身份，不访问真实资产。此补丁针对本次 SMB2 报文边界缺陷，不代表完整协议栈审计。

后续升级依赖时应保留或重新验证这些边界检查及回归测试；不要仅删除 `replace`。
部署时需要重新构建并替换实际运行的扫描子程序，已有二进制不会自动获得修复。
