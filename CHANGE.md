## 2026-12-25 11:33 修复 Flow 请求数预估空指针崩溃

- `pkg/tmplexec/flow/request_count.go` 仅在语法树包含 `finally` 块时累加该块的请求数。修复任务 689 在加载合法的 `try…catch` 模板时因访问空指针而退出的问题。
- `pkg/tmplexec/flow/request_count_test.go` 增加 `try…catch`、`try…finally` 和两者同时存在的回归用例。修复前复现了任务日志中的空指针异常，修复后请求数预估和关联的模板定向测试通过。回归用例使用模拟请求对象，未发起网络请求。
- 重新构建并替换部署环境使用的扫描器后生效。

## 2026-12-16 11:52 扫描任务增加域名解析 IP 禁扫开关

- 变动目录：`cmd/nuclei/`、`internal/runner/`、`pkg/types/`、`pkg/input/provider/list/`、`pkg/protocols/common/protocolstate/`、`pkg/js/libs/cryptoinventory/`；同步修改 `server/` 的任务配置、数据库字段迁移、预检和接口文档。按用户授权同步修改独立前端仓库。
- `pkg/types/types.go`、`cmd/nuclei/main.go`：增加并在配置复制时保留 `IgnoreResolvedIPExclusions` / `-ignore-resolved-ip-exclusions`，供服务端显式控制。独立 CLI 默认保持原有严格行为；服务端任务的 `block_resolved_ips` 默认 `false`，显式传入忽略解析 IP 禁扫参数，开启时显式传入 `false`。
- `pkg/protocols/common/protocolstate/host_policy.go`：统一构建原始目标和解析后地址两套策略。关闭任务开关时忽略域名解析地址的用户禁扫规则，原始 IP、主机名及独立内网访问限制继续校验；Fastdialer 通过拨号回调校验原始主机，HTTP 预检先过滤解析地址，再连接被检查的地址。
- `pkg/protocols/common/protocolstate/state.go`、`dialers.go`：初始化和存储两套策略，开关变化时重建当前执行实例的拨号器，避免沿用旧连接缓存；保留默认 DNS 系统回退。`headless.go`：主机校验复用扫描器解析缓存并按域名/直接 IP 选择地址策略。
- `pkg/js/libs/cryptoinventory/cryptoinventory.go`：密码盘点入口校验选择对应的地址策略，避免域名入口与实际拨号行为不一致；`cryptoinventory_test.go` 同步验证函数参数。
- `pkg/input/provider/list/hmap.go`：扫描全部解析地址时，根据开关决定是否用派生的 `CustomIP` 匹配禁扫，直接 IP 和域名规则仍生效。`internal/runner/inputs.go`：HTTP 输入探测使用解析地址策略，并单独校验原始主机。
- 新增 `pkg/protocols/common/protocolstate/host_policy_test.go` 和 `pkg/input/provider/list/resolved_ip_exclusions_test.go`：验证本地 DNS/实际连接、开关双态、直接 IP、域名、IPv6、独立内网限制、同执行实例重建、派生地址过滤。
- 服务端 `block_resolved_ips` 保存并用于配置回填、重新扫描、恢复、HTTP 预检、主动指纹与主扫描参数；启动时幂等新增数据库列，旧任务缺省为关闭。API 文档给出双态行为、示例和兼容说明。
- HTTP 预检的 HTTPS 连接复用策略校验后的拨号过程；代理请求及重定向单独检查原始目标，关闭开关时保留代理端解析能力，开启时检查本地解析地址。代理端实际 DNS 结果仍由代理决定。任务结束时向底层传输释放空闲连接。
- 独立前端 `src/pages/ScanTaskCreatePage.vue`：在“指定扫描目标与范围”增加默认关闭的“禁止域名解析的IP”，复用现有开关/提示样式，说明双态、共享 IP 影响和仍然生效的原始目标规则，显式提交布尔值。`src/utils/scanTaskRecreateDraft.js` 保留回填；新增定向单元/浏览器用例和 `playwright.scans.config.js`，同步 `SERVER_API.md`、`FE_API.md`。
- 验证：相关策略与输入过滤用例、DNS 回退及竞态测试、密码盘点入口测试、服务端任务配置/重新扫描/回填/预检测试、数据库迁移用例、HTTP 输入预检回归、CLI 与服务启动包编译检查通过。前端回填单元测试、两种主题各自明暗模式的四个浏览器用例和生产构建通过；构建保留既有 bundle 体积提示。仅使用虚构域名和本地服务测试，未运行全仓库测试。
- 生效方式：重新构建并重启服务端及扫描器、更新前端。端口发现阶段针对直接 IP 的禁扫保持原有行为；本开关不会保证恢复所有未命中目标。

## 2026-12-16 11:04 扫描器 DNS 无结果时回退系统解析

- 变动目录：`pkg/protocols/common/protocolstate/`、`pkg/types/`、`cmd/nuclei/`。
- `pkg/protocols/common/protocolstate/state.go`：默认启用 Fastdialer 的系统解析回退；扫描器 DNS 查询失败或没有 A/AAAA 地址时使用操作系统解析，结果复用既有缓存及连接网络策略。
- `pkg/protocols/common/protocolstate/dns_fallback_test.go`：以两个本地 DNS 服务模拟扫描器 DNS 和系统解析，覆盖主 DNS 成功、错误、空结果、双重失败、缓存、实际拨号和回退地址的禁扫策略。
- `cmd/nuclei/main.go`、`pkg/types/types.go`：保留原 `-system-resolvers` / `-sr` 参数兼容性，并更新说明，提示回退默认启用。
- 影响与边界：依赖实现对以点结尾的绝对域名直接查询，未触发系统回退；解析已成功但地址不符合预期时也不会回退。系统解析由操作系统执行，不使用扫描器 DNS 的代理、超时或自定义解析器配置；扫描器 DNS 重试后才回退，可能增加失败目标的等待时间。网络策略仍检查实际连接地址。变更不能保证解决所有历史未命中。
- 验证：`go test ./pkg/protocols/common/protocolstate -run '^TestScannerDNSFallback$' -count=1`、同一用例的 `-race` 测试及 `go test ./pkg/js/libs/cryptoinventory -count=1` 通过；`go test ./cmd/nuclei -run '^$'` 编译检查通过。完成修改代码的逐文件安全扫描并上报，无确认安全风险。重新编译并替换扫描程序后生效。

## 2026-12-16 10:43 密码盘点入口复用扫描器 DNS 并区分解析失败与策略拒绝

- 变动目录：`pkg/js/libs/cryptoinventory/`。
- `cryptoinventory.go`：入口主机校验改为使用当前执行实例的 Fastdialer DNS 解析器与缓存，消除入口额外依赖系统 DNS、与实际连接解析路径不一致的问题。保留主机规则及解析后地址的网络策略检查，策略缺失时拒绝执行；检查成功后仍由原拨号器执行连接。分别返回 DNS 查询失败、无地址和网络策略拒绝，修正拒绝消息中多传格式参数导致的 `%!(EXTRA...)` 文本。
- `cryptoinventory_test.go`：新增本地 DNS 与回环 TLS 集成测试，验证仅在扫描器自定义解析器中存在的虚构域名能够完成盘点；覆盖 IPv4/IPv6、DNS 错误与空结果、主机及地址拒绝、混合地址、缺失策略和错误链保留。
- 目的与影响：减少重复系统 DNS 查询造成的误拒绝，使后续日志能够区分解析故障和真实策略拒绝。没有放开禁扫规则，没有改动全局 `IsHostAllowed` 或其他协议库，没有改变 TLS 枚举与模板输出。
- 验证：`go test ./pkg/js/libs/cryptoinventory -count=1`、`go test -race ./pkg/js/libs/cryptoinventory -count=1`、`go test ./pkg/protocols/javascript -run '^TestCryptoInventoryTemplates$' -count=1` 通过；只使用保留域名和回环服务作为测试样本。完成两份修改代码的安全自查与上报，无确认安全风险。
- 生效方式：重新编译并替换扫描程序。历史未命中原因不能仅凭当前复测倒推，此修复不承诺恢复所有历史未命中目标。

## 2026-12-15 密码盘点补充版本关联、证书签名、有效期与证书链

- `pkg/cryptoinventory/certificate.go`：新增共享证书元数据 `CertificateMetadata`，读取证书自身的签名算法及有效期，不从主体公钥类型推断签名算法。已识别签名输出包含散列/填充信息的名称（例如 `SHA256-RSAPSS`），未识别签名保留 OID；有效期使用 UTC RFC3339 字符串 `not_before`、`not_after`。`is_ca` 取自解析后的 Basic Constraints，无法解析时省略。
- `pkg/cryptoinventory/summary.go`：去重汇总继续携带上述证书元数据，保留原始链的次序和内部引用，供模板转换成指纹关联。
- `pkg/cryptoinventory/ssh.go`：已完成的 SSH-2 握手记录协议版本 `SSH 2.0`，使模板能够输出对应的已协商 KEX；失败或仅声明算法的记录不会进入版本协商列表。
- 按用户要求修改外部 `manscan-templates/network/enumeration/` 的四个 `asymmetric-crypto-inventory*.yaml`：保留已有 JSON 数组、证书/公钥、算法汇总和 SSH 声明字段，新增 `versions`，其中每项包含 `version` 与 `negotiated_kex`（IKEv2 为 `received_kex`）。算法按版本独立去重；旧报告缺少版本时只保留原汇总，不猜测版本。
- TLS/STARTTLS、QUIC、DTLS 的证书项新增 `signature_algorithm`、`not_before`、`not_after`、`is_ca`。协议项新增 `certificate_chains`，每条链是按服务端发送顺序排列的 `{sha256, role}` 数组：`leaf` 表示首张服务证书，后续已解析的 CA 为 `ca`，其他链成员为 `chain`。直接引用已有证书指纹，不输出内部临时 ID；同一证书在不同链中的角色分别保留。链成员缺失时不输出该链，避免将 CA 错当成服务证书；这些关系不代表信任验证或完整路径构建。
- IKEv2 仍只输出认证前交换组证据，不生成未采集的证书字段；四模板等级均为 `low`，标签和端口选择规则保持原状。本次未增加 SAN、SNI、ALPN、扫描统计或错误字段。
- 新增 `pkg/cryptoinventory/certificate_test.go`：验证 EC 主体公钥与 RSA 签名的区分、SHA-1/RSA-PSS、未知签名 OID、UTC/GeneralizedTime 有效期、CA 属性、无效证书及汇总元数据保留。
- `pkg/protocols/javascript/crypto_inventory_test.go`：验证四模板的版本分组、原始/汇总报告兼容、指纹关联、不同链角色、局部 ID 隔离、缺失成员、证书去重和实际 TLS/SSH 握手输出。
- 验证：`go test ./pkg/cryptoinventory -count=1`、JavaScript 桥接相关定向测试及 `go test ./pkg/protocols/javascript -run '^TestCryptoInventoryTemplates$' -count=1` 均通过；四模板 YAML、`low` 等级、原标签、JSON 提取器及格式检查通过，完成本轮修改代码和模板的逐文件安全上报。
- 生效方式：重新编译并替换 ManScan 扫描程序，同时更新四模板；旧扫描程序缺少新证书元数据时，模板会省略对应字段。

## 2026-12-15 补充密码盘点的交换组枚举与 UDP 配置覆盖

- `pkg/cryptoinventory/tls.go`：先探测 TLS 1.0–1.3 可用版本，再独立强制 X25519、P-256、P-384、P-521，TLS 1.3 额外探测 X25519MLKEM768；旧版曲线探测仅提供 ECDHE 套件，避免传统 RSA 握手被误判为曲线协商。继续枚举套件和签名能力，跳过基线中已获得的重复结果，交换组始终读取真实握手状态。
- `pkg/cryptoinventory/ssh.go`：对服务端 KEXINIT 声明且本地 SSH 库支持的 KEX 逐项强制协商；不支持的算法保留声明并记录客户端限制，不提升为协商成功。主机公钥枚举复用已成功的 KEX，覆盖仅支持非默认 KEX 的服务。
- `pkg/cryptoinventory/udp.go`：QUIC v1/v2 默认枚举可接受的 h3、doq、hq-interop，可通过 ALPN 覆盖候选；在已成功的应用协议下分别探测五种 TLS 1.3 交换组。DTLS 1.2 分别枚举 X25519、P-256、P-384 与八种证书认证套件，支持自定义 ALPN。
- 新增 `pkg/cryptoinventory/dtls_curve.go`：有界采集 ServerKeyExchange 的三个曲线描述字节，处理分片、重传与冲突；只在库完成握手后使用实际曲线，校验其与请求一致。没有充分证据时保留曲线不可用状态，不从证书或请求推断。
- `pkg/cryptoinventory/ike.go`、新增 `ike_proposal.go`：增加组 21（ECP-521），现覆盖组 14/19/20/21/31；扩展 AES-CBC/CTR/GCM 的 128/192/256 位提议、ChaCha20-Poly1305 及 SHA-1/SHA-2 PRF/完整性变换。AEAD 独立提议，严格验证服务端实际选中项属于对应提议；保留 Cookie 重试、NAT-T 及公钥校验，仍只提供未认证的 IKE_SA_INIT 证据。
- `pkg/cryptoinventory/inventory.go`：同时检查上下文错误与实际截止时间，修复 socket 已超时但上下文取消尚未发布时漏标部分结果的问题，并阻止截止后的新拨号。
- `pkg/cryptoinventory/inventory_test.go`、`ssh_test.go`、`udp_test.go`、`ike_test.go`、新增 `dtls_curve_test.go`：增加 TLS/SSH 多交换组、QUIC 非默认组与 ALPN、DTLS 实际曲线与 ALPN、DTLS 分片异常、IKE GCM-only 响应及提议负例、P-521 公钥、截止时间边界回归。
- 按本次用户要求同步外部 `manscan-templates/network/enumeration/asymmetric-crypto-inventory*.yaml` 四个模板：更新实际能力说明，TCP 最大尝试次数 64→128、IKEv2 4→16，DTLS 新增 `crypto_alpn`。全部保持 `low`、原标签与精简证书/公钥/交换组 JSON 输出，显式目标端口优先规则保持不变。
- 验证：密码盘点、JavaScript 桥接及四模板加载/投影/本地握手的定向测试通过；`go test -race ./pkg/cryptoinventory -count=1` 通过；预算相关测试连续 20 次通过。完成修改代码与模板的逐文件安全上报。
- 生效方式与边界：需要重新构建并替换 ManScan 扫描程序，同时更新四模板。覆盖仍受连接/时间预算和客户端算法实现限制；未实现 TLS 有限域 DHE、DTLS 1.0/1.3、需 PSK 的 DTLS 服务和全部 IKE 组/变换，未探测到不代表服务端不支持。

## 2026-12-15 显式目标端口优先于模板默认端口

- `pkg/protocols/common/contextargs/contextargs.go`：`UseNetworkPort` 仅在输入未指定端口时应用模板默认值；URL 中显式指定的 80、443、8080、8443 等端口与裸 `host:port` 一样保留。移除保留端口替换规则，旧 `exclude-ports` 参数继续兼容接收，但不再改变显式目标端口。使用绝对地址解析保留单标签主机名；UDP 缺省端口补齐后保留 `udp://` 标记。
- `pkg/protocols/javascript/js.go`：仅在 UDP 输入确有端口时覆盖模板候选端口，修正 `udp://主机` 未写端口时无法使用模板默认值的问题；同步端口处理注释。
- `pkg/protocols/network/request.go`、`network.go`：同步网络请求端口优先级与旧参数兼容说明；现有端口预检、请求估算和执行复用公共端口选择逻辑。
- `pkg/protocols/common/contextargs/contextargs_test.go`：回归覆盖显式 URL 端口、无端口 URL、路径中的冒号、单标签主机、IPv4/IPv6、UDP、旧排除参数及重复调用。
- `pkg/protocols/javascript/js_test.go`：验证 JavaScript 实际收到的端口符合输入优先规则，并覆盖 UDP 缺省端口与共享目标不被修改。
- `pkg/protocols/network/request_test.go`：验证显式 URL 端口跳过模板候选端口预检、请求估算按实际固定端口去重；无端口输入继续使用模板候选端口。
- 验证：公共端口选择、UDP 输入、网络端口预检与请求估算、JavaScript 实际端口、四个密码盘点模板，以及自动扫描指纹端口缓存复用的定向测试全部通过。
- 生效方式：重新构建并替换 ManScan 扫描程序；无需修改四个密码资产盘点模板。

## 2026-12-15 恢复 TLS 系列及 IKEv2 密钥交换输出

- 直接修正外部 `manscan-templates/network/enumeration/` 中四个盘点模板的投影逻辑：TCP 模板恢复 TLS/六类 STARTTLS 的密钥交换，QUIC/DTLS 模板恢复已协商的交换组，使用按协议去重的 `negotiated_kex`；保留证书和此前恢复的 SSH 信息。只从成功协商的旧版 TLS 套件提取传统 RSA 密钥交换，不从 RSA 证书或 TLS 1.3 对称套件推断密钥交换；ECDHE 无具体曲线时明确标为曲线不可用。
- IKEv2 模板恢复已收到并校验的 DH/ECDH 组，使用 `received_kex`，不把 Cookie、建议组、声明或认证前交换误记为已认证连接。
- `pkg/protocols/javascript/crypto_inventory_test.go`：增加原始/汇总报告下四模板的密钥交换去重验证，覆盖六类 STARTTLS、传统 RSA、未知曲线占位过滤、失败记录不混入、IKE 证据强度、单个完整 JSON 数组提取；扩展本地 TLS 服务测试，分别验证默认 TLS、仅传统 RSA 和仅 ECDHE_RSA 套件，并继续运行已有 SSH 双主机密钥测试。
- 保持不输出 SAN、对称套件、扫描次数、覆盖信息和错误；未修改扫描引擎或新增模板副本，无需重新编译，更新模板后重新扫描生效。

## 2026-12-15 恢复 SSH 非对称算法盘点输出

- 修正此前仅投影证书造成 SSH 信息全部被过滤的问题。直接修改外部 `manscan-templates/network/enumeration/asymmetric-crypto-inventory.yaml`，在现有 JSON 数组中合并一项 SSH 结果，保留去重后的主机公钥、位数、指纹、已协商主机密钥算法及 KEX、服务端声明的主机密钥算法及 KEX。兼容原始报告和汇总报告，保留未知声明名称并排除扩展标记；只有已完成握手的算法进入 `negotiated_*`，声明列表使用 `offered_*`。
- `pkg/protocols/javascript/crypto_inventory_test.go`：新增原始与汇总报告兼容、重复公钥去重、未知声明、失败握手不误记为已协商，以及本地 Ed25519/ECDSA 双主机密钥 SSH 服务的模板执行回归验证。原有 TLS 证书数组和其他模板验证继续保留。
- 输出仍为一个 JSON 数组，不恢复对称套件、SAN、扫描统计、错误和临时编号。此次修正仅恢复 TCP 模板的 SSH 输出，不改动其他三个模板或扫描引擎，无需重新编译。

## 2026-12-15 证书盘点仅输出去重证书数组

- 按用户明确要求，直接修改外部 `manscan-templates/network/enumeration/` 下四个 `asymmetric-crypto-inventory*.yaml` 模板：输出一个只含证书指纹和公钥信息的去重 JSON 数组，去掉 SAN、扫描元数据、协商详情、错误和临时编号；无证书时不命中。
- `pkg/protocols/javascript/crypto_inventory_test.go`：从独立模板仓库验证实际模板，可通过 `MANSCAN_TEMPLATES_DIR` 指定目录；默认同级仓库不存在时跳过集成测试。覆盖四模板加载、证书去重、共用公钥的不同证书保留、空数组不命中，以及回环 TLS 响应、完整数组提取和内部请求计数。
- 删除本轮先前生成的 `docs/templates/network/enumeration/` 四个替换副本及 `docs/CRYPTO_INVENTORY.md`，撤回 README 的临时导航改动，不保留重复模板。无需重新编译扫描器，重新扫描使用新模板。

## 2026-12-15 精简密码盘点结果并限制为当前目标

- `pkg/cryptoinventory/`：
  - `inventory.go`：只使用输入域名自身作为 SNI，IP 输入不发送 SNI；移除证书 SAN 扩展和输出中的 DNS 名称，拒绝其他名称的 SNI 覆盖。兼容接收旧 `discover_names`、`max_names` 参数但不再生效；版本、套件、客户端能力枚举继续执行。
  - 新增 `summary.go`：按协议汇总证据，证书与 SSH 主机密钥按指纹去重，证书链和协商记录使用局部编号引用。相同版本、状态、交换组、证书链和主机密钥的记录合并套件与客户端配置；重复失败合并计数，保留声明算法、未知名称、证据强度、尝试次数与截断信息。IKEv2 保留逐交换组结果以兼容原模板。
  - `inventory_test.go`、`udp_test.go`：验证旧参数即使开启扩展，也仅探测当前域名或 IP；验证版本、套件及不同公钥证书仍被采集，域名 SNI 与 IP 空 SNI 符合输入，其他 SNI 在拨号前拒绝。
  - 新增 `summary_test.go`：验证重复证书压缩、不同证书链共用 CA、不同证据强度不误合并、主机密钥去重、错误合并、未知算法保留、IKE 兼容以及空结果格式。
  - 新增 `README.md`：说明当前目标边界、汇总字段、局部证书/密钥编号和旧参数兼容行为。
- `pkg/js/libs/cryptoinventory/cryptoinventory.go`：`Probe` 序列化汇总结果，原始逐次证据仍保留在 Go `Report` 中；`pkg/js/generated/ts/cryptoinventory.ts` 同步接口说明。
- `pkg/protocols/javascript/crypto_inventory_test.go`：改为使用随测试保存的模板，避免依赖已不存在的 `docs/templates/`。验证旧模板直接消费新汇总、保持命中与请求计数，并仅输出一条元数据和一条 TLS 协议结果。
- `pkg/protocols/javascript/testcases/`：新增 `legacy-asymmetric-crypto-inventory.yaml`、`legacy-asymmetric-crypto-inventory-quic.yaml`、`legacy-asymmetric-crypto-inventory-dtls.yaml`、`legacy-asymmetric-crypto-inventory-ikev2.yaml`，作为现有模板过滤器和旧扩展参数的兼容测试样本。
- 根目录 `README.md`：将盘点导航更新为随代码维护的说明文件。未修改外部模板仓库或前端项目；重新构建扫描器后现有模板即可获得精简结果并停止 SAN 扩展。
- 验证：仅运行 `pkg/cryptoinventory`、`pkg/js/libs/cryptoinventory` 和 JavaScript 的 `TestCryptoInventoryTemplates` 定向测试，使用虚构样本与回环服务。模拟 28 次握手、3 次失败的 JSON 从 34,741 字节减至 1,612 字节；不缩减当前目标的算法枚举范围。

## 2026-12-15 扩展网络非对称密码资产盘点

- 新增目录 `pkg/cryptoinventory/`，提供无需账号认证的有界密码资产探测：
  - `inventory.go`：统一端点、协议选择、SNI 队列、连接/时间预算、证据状态、部分覆盖标记及限速计数 hook；SNI 不改变连接目标。
  - `certificate.go`：从证书 SPKI 解析主体公钥算法、OID、曲线、已知位数和公钥摘要；按服务端发送顺序记录整条证书链与证书摘要，未知算法保留 OID。
  - `starttls.go`：新增 SMTP、IMAP、POP3、FTP、LDAP 和 PostgreSQL TLS 升级流程；对行长度、BER 长度、响应类型与状态做边界校验。
  - `tls.go`：枚举 TLS 1.0–1.3 的本地支持套件；TLS 1.3 使用自定义 ClientHello 控制套件并分别尝试 RSA、ECDSA、Ed25519 签名能力，采集不同证书。
  - `ssh.go`：直接读取结构化 KEXINIT，握手失败也保留主机密钥和 KEX 声明，未知算法不再被名称白名单过滤；单列扩展信号，分别探测可实现的主机密钥算法并输出密钥指纹、SPKI 指纹和位数。
  - `udp.go`：通过扫描器已连接的 UDP socket 探测 QUIC v1/v2 和 DTLS 1.2；QUIC 采样不同组能力，DTLS 枚举证书认证套件，记录证书链并阻止 socket 目标变更。
  - `ike.go`：新增 IKEv2 IKE_SA_INIT 组 14/19/20/31 探测、Cookie 单次重试和 4500 Non-ESP Marker；校验响应 SPI、交换类型、消息 ID、负载链、提案与 KE 公钥。仅记录认证前证据，不建立隧道。
  - `inventory_test.go`：回环 TLS 服务验证多版本、多套件、多 SNI、不同公钥类型及证书链，并覆盖未知 OID、输入校验和取消预算。
  - `starttls_test.go`：验证六类升级流程与拒绝/畸形响应。
  - `ssh_test.go`：验证多种主机密钥以及未知 KEX、未知套件导致失败时完整声明仍保留。
  - `udp_test.go`：回环 QUIC、DTLS 握手及套件枚举，覆盖 UDP 目标固定约束。
  - `ike_test.go`：验证合法响应、报文截断、错误 SPI/负载/提案以及回环 Cookie 重试。
- 新增 `pkg/js/libs/cryptoinventory/cryptoinventory.go`、`cryptoinventory_test.go`：暴露 `Probe` JSON 接口，复用扫描器网络策略与拨号，继承 Goja 的真实会话上下文，覆盖禁扫、缺失上下文、非法参数与取消。
- 新增 `pkg/js/generated/go/libcryptoinventory/cryptoinventory.go`、`pkg/js/generated/ts/cryptoinventory.ts`：注册并说明 `nuclei/cryptoinventory`；`pkg/js/compiler/pool.go` 加载该模块。
- 修改 `pkg/protocols/javascript/js.go`：为密码盘点各连接尝试接入可取消限速与实际请求计数；不改变普通 JavaScript 请求的计数路径。新增 `crypto_inventory_test.go`，验证四个模板可加载、UDP 适配、实际 TLS 命中和请求计数。
- 修改 `pkg/protocols/ssl/certificate.go`：复用统一证书解析，保留原有 SSL 公钥字段；原有 RSA、EC、Ed25519 证书测试继续通过。
- 根目录配套：`go.mod`、`go.sum` 固定 QUIC/DTLS 新依赖并声明 uTLS 直接依赖；`README.md` 添加使用导航；`.gitignore` 仅放行本次盘点说明和四个配套模板，其他生成文档仍忽略。
- `docs/CRYPTO_INVENTORY.md` 说明配置、证据含义、调用示例和明确的覆盖边界；`docs/templates/network/enumeration/` 提供 TCP、QUIC、DTLS、IKEv2 模板。未修改外部模板仓库。增强 TCP 模板按输入端点选择协议，不再隐式补扫同主机的 22 端口，SSH 端口应加入目标清单。
- 验证：仅执行 `pkg/cryptoinventory`（含 race）、`pkg/js/libs/cryptoinventory`、JavaScript 的 `TestCryptoInventoryTemplates` 和 SSL 的 `TestSSLProtocolCertificatePublicKey` 定向测试；不运行全仓库测试，不探测真实资产。
- 边界：不承诺全部算法或全部 SNI；不覆盖 SSLv2/3、有限域 DHE TLS 套件、国密 TLS/TLCP、DTLS 1.0/1.3、IKEv1 或全部 IKE 提案组合；QUIC 套件为采样，SSH 声明不等于逐一验证。到达预算时显式返回部分覆盖。需重新构建扫描器并使用配套模板才启用增强能力。

## 2026-12-15 17:40 SSL 模板可读取服务端证书公钥算法

- 变动目录：`pkg/protocols/ssl/`。
- `certificate.go`：从叶子证书的 `SubjectPublicKeyInfo` 解析公钥算法标识符和命名曲线；未知算法仍提供 OID，不使用签发者的签名算法推断，也不把证书 PEM 加入扫描输出。
- `ssl.go`：将 `public_key_algorithm`、`public_key_oid`、`public_key_curve` 提供给 SSL 响应 JSON、匹配器、提取器和 Flow，复用原有 TLS 探测。
- `ssl_test.go`：用本地 TLS 服务验证 RSA、EC 和 Ed25519 证书字段，其中 EC 和 Ed25519 证书由 RSA CA 签发，覆盖公钥算法与证书签名算法不同的场景。

## 2026-12-14 10:44 自动映射漏洞扫描复用指纹阶段 TCP 端口失败结果

- 变动目录：`pkg/protocols/common/automaticscan/`。
- `automaticscan.go`：将单目标指纹阶段的端口探测结果随映射结果传递给后续漏洞扫描；执行前跳过全部静态 TCP 端点均已确认失败的模板。保留原映射列表、模板数量和预估请求数，跳过仅推进逻辑完成进度，不增加实际请求数或错误数。
- `fingerprint_ports.go`：复用统一的静态端点解析规则，增加只查询已完成失败结果的判断，不对未知端点补发探测；使用原子失败标记避免将尚未完成的探测误判为不可达。保留多端口任一可达或未知时正常执行，以及 HTTP 服务端口、动态地址、混合协议、自包含和 Flow 模板不被新逻辑跳过的边界。
- `fingerprint_ports_test.go`：新增失败结果复用、未完成探测、TLS 候选、多端口、动态地址、混合协议及不同目标和新扫描隔离的定向测试。
- `mapped_ports_test.go`：新增本地回环 TCP 探测到自动映射执行的集成测试，覆盖聚类开启和关闭、失败缓存传递、端口恢复后仍沿用本次结果、跳过进度、请求预估与模板计数，以及无继承缓存时正常执行。
- `udp_target_test.go`：适配指纹结果携带端口探测上下文，继续验证 UDP 指纹和后续模板均实际执行。
- `doc.go`：说明跨阶段复用的适用条件和生命周期。
- 目的与影响：减少后续静态 TCP 漏洞模板对已失败端点的重复连接等待。按用户要求，结果在同一目标的本次扫描中不设过期时间；不跨目标共享、不持久化，也不跨扫描复用。因此端口在本次扫描中途恢复时仍可能被跳过，新扫描重新探测。

## 2026-12-08 11:31 修复 SMB2 异常响应导致扫描子进程崩溃

- 变动目录：新增 `server/third_party/goimpacket/` 本地依赖副本；同时修改根目录 `go.mod`。
- `server/third_party/goimpacket/`：从已使用版本 `v0.0.0-20260422121140-7085336a0415` 的 Go 模块缓存复制 `pkg/`、`internal/` 非测试源码、必需嵌入资源、模块文件和许可证，不升级依赖。文件清单及原始校验值见 `SOURCE_FILES.sha256`；除下述补丁文件外，复制文件保持原样。
- `server/third_party/goimpacket/pkg/third_party/smb2/conn.go`：在解析会话字段和复合响应偏移前验证完整 SMB2 响应，包括解密后的报文；拒绝空/短报文、错误头部、无效偏移及不完整尾部。异常连接关闭，所有等待请求收到错误，避免接收协程切片越界使扫描子进程以状态码 2 退出。
- `server/third_party/goimpacket/pkg/third_party/smb2/conn_bounds_test.go`：新增基于内存连接的回归测试，覆盖握手、会话、加密响应中的异常报文、正常单报文/复合报文，以及公开拨号入口返回错误，测试不访问真实资产。
- `server/third_party/goimpacket/README.manscan.md`、`SOURCE_FILES.sha256`：记录来源、补丁范围、定向验证命令、文件基线及后续升级维护要求。
- 根目录 `go.mod`：增加本地 `replace`，保证常规扫描器构建使用修复版本。部署须重新构建并替换扫描子程序；不修改前端或模板项目。

## 2026-12-03 18:32 端口发现替换裸 IP 并接入 UDP 后续扫描

- 变动目录：`internal/runner/`、`pkg/core/`、`pkg/input/provider/list/`、`pkg/protocols/common/automaticscan/`、`pkg/protocols/common/contextargs/`、`pkg/protocols/javascript/`、`pkg/protocols/utils/`、`pkg/templates/`；同时调整 `server/internal/service/` 和 `server/API.md`。
- `internal/runner/inputs.go`、`inputs_test.go`：显式 UDP 目标跳过 httpx 初始化，测试没有缓存时也不触发 HTTP 探测。
- `pkg/core/execute_options.go`、`executors.go`、新增 `udp_target_test.go`：普通扫描按目标协议筛选模板；UDP 不运行 TCP、HTTP 或自包含模板；模板数量与请求估算排除不适用目标，覆盖协议路由和计数。
- `pkg/input/provider/list/exclusions.go`、`hmap.go`、新增 `udp_target_test.go`：旧 URL 解析器读取不带 UDP 标记的 host:port，同时保留原目标身份；主机、端口、CIDR 禁扫继续匹配 UDP，验证同号 TCP/UDP 的去重和排除。
- `pkg/protocols/common/automaticscan/automaticscan.go`、`fingerprint_ports.go`、新增 `udp_target_test.go`：UDP 不执行 Wappalyzer 或 TCP 指纹端口预检；指纹与映射后的漏洞模板按协议筛选；通过回环 UDP 服务验证指纹和后续模板实际收发。
- `pkg/protocols/common/contextargs/contextargs.go`、`metainput.go`、新增 `transport.go`、`transport_test.go`：统一识别 UDP 目标，保持显式端口，供解析边界读取纯端点；主机错误缓存地址区分 TCP 与 UDP，覆盖 IPv4/IPv6 及常用端口。
- `pkg/protocols/javascript/js.go`：UDP 目标使用发现端口，不按模板候选端口重复执行；提取 IP 并将 UDP 协议写入结果 Scheme，供现有资产逻辑识别。
- `pkg/protocols/utils/fields.go`、新增 `udp_fields_test.go`：输出字段解析兼容 UDP，保留 URL、IP、端口和协议。
- `pkg/templates/request_count.go`、新增 `request_count_test.go`：集中定义 UDP 模板适配规则，接受带 udp 标签且无 tcp 标签及其他协议请求的 JavaScript 模板；不适配目标的请求预估为零。
- 服务端配套：端口发现不直接写入主机和端口资产，结果替换裸 IP；TCP/UDP 均进入后续扫描。无端点时跳过主扫描，旧缓存升级时重置目标断点；资产写入沿用原结果处理，防止 UDP 与同端口 HTTP/TCP 状态串用。
- 目的与影响：避免原裸 IP 重复扫描，让 UDP 进入后续检测；仅端口发现不再生成资产。既有资产不删除，未开启端口扫描的普通输入保持原行为。详见 `server/PORT_SCAN_PIPELINE.md`。

## 2026-11-30 17:32 自动指纹复用 TCP 端口探测结果

- 变动目录：`pkg/protocols/common/automaticscan/`。
- `automaticscan.go`：自动指纹执行前检查目标端口探测结果，对确定全部端口不可达的 TCP 指纹模板记录跳过进度。
- `fingerprint_ports.go`：针对 HTTP 目标，将静态 TCP 指纹端点按目标和端口去重，复用扫描器拨号器、限速器和超时配置，最多探测三次，并将探测计入进度；排除 HTTP 服务端口和无法安全确定的端点。
- `fingerprint_ports_test.go`：验证并发模板共享端口失败结果，以及 HTTP 服务端口和动态地址保持原执行行为。
- 修改目的或影响：减少 FTP 等大量模板对同一不可达端口的重复连接；多端口模板只在全部候选端口不可达时整体跳过，JavaScript、UDP 和动态端点不改变执行行为。

## 2026-11-30 12:05 通用化测试和文档中的资产地址

- 变动目录：`pkg/input/provider/list/`、`server/internal/`，以及根目录和 `server/` 文档。
- `pkg/input/provider/list/hmap_test.go`：将禁扫测试中的具体地址和网段替换为虚构私网地址，保留相邻地址和 CIDR 匹配关系。
- `server/internal/pkg/scanruntime/runtime_test.go`、`server/internal/repository/asset_host_port_repository_test.go`、`server/internal/repository/asset_host_repository_test.go`、`server/internal/service/asset_host_service_test.go`、`server/internal/service/scan_task_asset_domain_test.go`、`server/internal/service/scan_task_service_test.go`：将测试数据和断言中的具体资产地址替换为虚构地址，保留端口、组件和私网分类测试语义。
- `server/API.md`：将接口示例中的具体资产地址替换为虚构地址。
- `AGENTS.md`：增加禁止在测试数据和文档中保留真实资产地址，以及真实环境测试后清理或随机化地址的要求。
- `CHANGE.md`：通用化历史记录中的具体地址，并记录本次变更。
- 修改目的或影响：减少当前仓库文件中暴露具体资产地址及关联信息的风险；不改动运行时业务逻辑或 Git 历史。

## 2026-11-27 18:29 修复自动扫描聚类结果传递与指纹回调

- 变动目录：`pkg/protocols/common/automaticscan/`、`pkg/templates/`。
- 变动文件：
  - `pkg/protocols/common/automaticscan/util.go`：移除聚类分支中对 `finalTemplates` 的同名局部变量声明，实际返回聚类后的执行列表，并保留聚类前模板用于请求预估。
  - `pkg/protocols/common/automaticscan/automaticscan.go`：按命中结果中的原始模板 ID 和名称提取指纹标签；保留每个目标聚类前的有效模板列表，用于加载日志和跨目标去重后的插件数量统计。
  - `pkg/templates/cluster.go`：聚类执行器的 `ExecuteWithResults` 将每个原始模板的命中事件传回调用方扫描上下文，保持指纹回调与结果收集完整。
  - `pkg/protocols/common/automaticscan/automaticscan_test.go`：模板数量去重测试使用原始模板列表。
  - `pkg/protocols/common/automaticscan/clustering_test.go`：通过本地 HTTP 服务覆盖开启和关闭聚类时的实际请求次数、原始模板结果、指纹标签到漏洞模板的映射、插件数量以及聚类前后请求预估。
- 修改目的或影响：自动指纹及后续漏洞扫描实际复用可聚类请求，避免只计算聚类却继续执行原始列表；保留原始检测规则及插件数量语义，不改变 `daily_clustering`、`daily` 默认标签及显式关闭聚类的行为。

## 2026-11-27 自动映射额外加载 daily 模板

- 变动目录：`pkg/protocols/common/automaticscan/`。
- 变动文件：
  - `automaticscan.go`：指纹识别和标签过滤完成后，自动映射漏洞模板时在指纹标签之外追加 `daily_clustering`、`daily` 两个模板标签；去重后再执行模板加载。即使没有识别到指纹标签，也会按这两个标签加载模板。指纹识别日志仍只展示实际识别及用户传入的标签。
  - `automaticscan_test.go`：新增定向测试，覆盖追加标签、重复标签去重，以及没有指纹标签时仍保留两个默认标签。
- 修改目的或影响：自动扫描除指纹映射到的漏洞模板外，也会执行带 `daily_clustering` 或 `daily` 标签的模板；这些模板按现有标签匹配和模板加载规则筛选。

## 2026-11-27 15:58 调整 HTTP 响应默认读取上限

- 变动目录：`pkg/protocols/http/`、`pkg/types/`。
- `pkg/protocols/http/request.go`：将 HTTP 模板请求的默认响应体读取上限从 10 MiB 调整为 5 MiB；模板 `max-size` 和显式全局读取上限仍按原有优先级生效。
- `pkg/types/types.go`：将 SDK 默认选项中的响应读取上限同步调整为 5 MiB，保持不同入口的默认值一致。
- 修改目的或影响：降低未显式指定上限时读取大型 HTTP 响应的资源消耗；超过上限的响应内容无法参与匹配。

## 2026-11-10 18:36 自动映射过滤 DNS 元标签

- 变动目录：`pkg/protocols/common/automaticscan/`、`docs/`，并同步更新根目录变更记录。
- 变动文件：
  - `pkg/protocols/common/automaticscan/automaticscan.go`：自动映射模板筛选前新增对 `dns` 标签的大小写不敏感过滤，停止过滤 `waf`；`tech`、`favicon`、`detect`、`dns` 由最终标签过滤函数统一处理。
  - `pkg/protocols/common/automaticscan/automaticscan_test.go`：扩展定向测试，覆盖四种标签及大小写变体被过滤，并验证 `waf` 和普通技术标签保留。
  - `docs/指纹识别模版标签输出清单.md`：说明 `dns` 会过滤、`waf` 会保留，并解释模板命中阶段与自动映射阶段的标签区别。
- 修改目的或影响：避免 DNS 协议分类标签参与漏洞模板映射，同时允许 WAF 类型标签继续映射；DNS 指纹模板命中厂商 matcher 后，其厂商标签与 `waf` 均可参与映射。

## 2026-11-07 01:06 网络模板命中普通 TCP 后跳过同端点 TLS 候选

- 变动目录：`pkg/protocols/network/`，并同步更新根目录变更记录。
- 变动文件：
  - `pkg/protocols/network/request.go`：同一网络请求中，单载荷普通 TCP 候选已产生检测命中时，跳过同一地址的后续 TLS 候选，并将其计入已跳过请求；未命中、连接失败或多载荷场景仍继续执行 TLS。
  - `pkg/protocols/network/request_test.go`：验证普通 TCP 命中只发起一次实际连接，未命中仍尝试 TLS，并检查跳过请求计数。
- 修改目的或影响：减少 Redis 等双传输方式识别模板在普通 TCP 已识别服务时的不必要 TLS 握手；静态请求预估继续表示可能执行的候选总数，实际请求数会因命中后跳过而低于预估。

## 2026-11-07 00:48 修复网络模板执行候选与请求预估不一致

- 变动目录：`pkg/protocols/network/`、`pkg/templates/`、`pkg/core/`、`pkg/protocols/common/automaticscan/`，并同步更新根目录变更记录。
- 变动文件：
  - `pkg/protocols/network/network.go`：逐个地址解析 TLS 标志，避免 TLS 配置串到后续普通 TCP 地址。
  - `pkg/protocols/network/request.go`：按地址与 TLS 模式区分候选；前一地址连接失败后继续尝试后续地址，并避免同一请求的不可达缓存提前拦住回退候选；按目标实际端口合并规则估算网络请求数。
  - `pkg/protocols/network/request_test.go`：覆盖固定目标端口、多端口预检、关闭聚类、普通 TCP 与 TLS 候选、连接失败及不可达缓存后的 TLS 回退。
  - `pkg/templates/request_count.go`：新增模板按目标调整网络请求数的计算入口。
  - `pkg/core/execute_options.go`、`pkg/core/executors.go`：普通扫描的聚类前后总请求数及跳过请求数使用按目标端口计算的结果。
  - `pkg/core/executors_test.go`：验证显式目标端口下的网络模板请求预估。
  - `pkg/protocols/common/automaticscan/util.go`、`automaticscan.go`：自动映射在聚类前和最终模板阶段均按目标端口统计请求数。
  - `pkg/protocols/common/automaticscan/automaticscan_test.go`：验证自动映射的总请求数和聚类前请求数口径。
- 修改目的或影响：显式端口目标不再按模板中合并掉的端口重复预估；同一地址的普通 TCP 与 TLS 会分别尝试，首个候选失败也不再遗漏后续候选。`pre_cluster_total_requests` 与最终预估同步采用新口径，历史任务统计不自动重算。

## 2026-11-06 19:22 多端口网络模板避免对固定端口目标重复预检

- 变动目录：`pkg/protocols/network/`，并同步更新根目录变更记录。
- 变动文件：
  - `pkg/protocols/network/request.go`：多端口网络模板执行前，比较各模板端口作用后的实际目标地址；若用户指定端口使所有候选端口指向同一地址，直接使用首个模板端口执行一次，跳过重复的 TCP 端口预检。
  - `pkg/protocols/network/request_test.go`：覆盖裸 `IP:端口`、带自定义端口的 URL、无端口目标和会被模板端口替换的 HTTP 默认端口。
- 修改目的或影响：避免 Redis 等多端口模板对明确指定端口的扫描目标重复建立预检连接，同时保留真正需要在不同端口之间筛选的预检行为。

## 2026-11-06 16:46 主扫描复用扫描前 HTTP 存活探测结果

- 变动目录：`internal/runner/`、`server/internal/service/`，并同步更新根目录变更记录。
- 变动文件：
  - `server/internal/service/scan_task_asset_domain.go`、`scan_task_service.go`：将本任务的扫描前探测缓存路径传给主扫描子进程；仅在实际执行前置 HTTP 探测的任务中传递。
  - `internal/runner/inputs.go`：主扫描器从前置缓存读取各原始目标选出的 HTTP/HTTPS URL；已探测且无响应的目标不再重复发起 httpx 请求，缺少有效缓存的目标仍按原逻辑探测。
  - `internal/runner/inputs_test.go`：验证存活与无响应目标均跳过第二轮 httpx，且未完成或无效缓存仍允许回退探测。
- 修改目的或影响：避免服务端前置 GET 探测后，主扫描器再对同一批裸域名/IP 执行耗时的 HEAD 探测；复用前置阶段选定的协议，缩短主扫描启动到首次进度更新的等待时间。

## 2026-11-05 19:13 域名组件按目标完成指纹识别后同步存活状态

- 变动目录：`pkg/core/`、`pkg/output/`、`pkg/protocols/common/automaticscan/`、`server/internal/`，并同步更新根目录变更记录。
- 变动文件：
  - `pkg/core/execute_options.go`：主动指纹的逐目标执行完成后发出目标完成事件；没有可执行模板时也逐目标发出完成事件。
  - `pkg/output/output.go`、`pkg/output/multi_writer.go`：将目标完成事件写入有序 JSON 输出流，并透传给组合输出器。
  - `pkg/protocols/common/automaticscan/automaticscan.go`：自动模板映射在单个目标完成指纹探测和检测模板后发出完成事件。
  - `server/internal/pkg/scanruntime/runtime.go`、`runtime_test.go`：解析并转发目标完成事件，避免将控制事件记录为扫描结果。
  - `server/internal/repository/asset_domain_repository.go`、`asset_domain_repository_test.go`：新增仅将旧组件标记失活的仓储操作，并验证不改写首次及最近发现时间。
  - `server/internal/service/asset_domain_service_asset_queue.go`：按输出顺序先持久化指纹结果，再对已完成目标执行旧组件失活检查。
  - `server/internal/service/scan_task_asset_domain.go`、`scan_task_asset_domain_test.go`、`scan_task_preflight_fingerprint_test.go`：前置主动指纹按目标执行并接收完成事件，逐目标同步组件状态；覆盖无识别功能与任务结束场景。
  - `server/internal/service/scan_task_service.go`、`vulnerability_result.go`：自动映射启用目标完成事件，并移除任务成功结束时的组件二次同步。
  - `server/API.md`：同步域名资产列表与详情接口的组件发现时间和存活状态口径。
- 修改目的或影响：单个目标识别完成后即可看到该地址旧组件的最新 `is_alive`，无须等待其他目标或任务结束；`last_found_at` 只在组件被实际识别并写入时更新，旧组件失活和任务结束均不改写发现时间。

## 2026-11-04 20:02 修复禁扫目标仍被前置探测

- 变动目录：`pkg/input/provider/list/`、`server/internal/service/`、根目录文档。
- 变动文件：
  - `pkg/input/provider/list/exclusions.go`：新增可复用的禁扫规则匹配器，按主机、端口、正则、CIDR 和 ASN 规则过滤目标，供服务端在前置探测前使用。
  - `pkg/input/provider/list/hmap.go`、`hmap_test.go`：主扫描输入过滤复用同一匹配逻辑，并验证两条执行路径对精确主机、端口、正则及 CIDR 的判断一致。
  - `server/internal/service/scan_task_service.go`：在任何前置探测之前记录禁扫命中日志，将允许目标分别传给前置探测与主扫描；全部目标被排除时直接跳过执行，插件数量记为 0。
  - `server/internal/service/scan_task_exclusions_test.go`：验证普通扫描和截图任务的禁扫目标不产生 HTTP 请求，混合目标中的允许目标仍被探测并进入主扫描。
  - `server/API.md`：补充禁扫事件的触发时机和前置探测、截图、主扫描的过滤范围。
- 修改目的或影响：修复任务 432 这类全部命中禁扫名单的目标仍发生前置探测请求的问题；禁扫日志在请求之前可见。

## 2026-11-04 19:43 记录禁扫名单命中目标

- 变动目录：`pkg/input/provider/list/`、`server/internal/pkg/scanruntime/`、`server/internal/service/`、根目录文档。
- 变动文件：
  - `pkg/input/provider/list/hmap.go`：在输入目标被精确规则、正则或 CIDR 禁扫规则移除时，记录目标和首次命中的规则；后续动态发现同一已排除目标时也记录跳过原因。
  - `pkg/input/provider/list/hmap_test.go`：验证被排除目标对应的规则和未被排除目标状态。
  - `server/internal/pkg/scanruntime/runtime.go`、`runtime_test.go`：将扫描器的禁扫日志转为可见的 `target_excluded` 任务事件，并覆盖主扫描输出解析。
  - `server/internal/service/scan_task_asset_domain.go`、`scan_task_asset_domain_test.go`：主动指纹子进程的输出也保留禁扫事件，并覆盖 stderr 解析。
  - `server/API.md`：说明禁扫事件和所有目标被排除时的插件数量口径。
- 修改目的或影响：任务目标命中禁扫名单时，扫描日志明确显示被跳过的目标及规则，避免任务以 0 插件、0 命中结束却没有原因提示；过滤规则和扫描行为不变。

## 2026-10-30 23:21 移除漏洞结果自动脱敏

- 变动目录：`pkg/output/`
- 变动文件：`pkg/output/output.go`
- 具体修改内容：移除 `StandardWriter` 写入结果前对请求、响应、curl 命令和匹配内容执行的默认及自定义字段脱敏逻辑，包括脱敏正则和缓存字段；保留既有 `-redact` 参数定义以兼容启动参数，但该参数不再修改输出内容。
- 修改目的或影响：漏洞结果中的 HTTP 请求和响应会按原始内容写入，避免脱敏正则处理 JSON 编码响应时破坏 `response` 字段结构，确保 `manscan_vulnerabilities.detail` 能保持合法且完整的请求/响应格式。该变更会使输出中可能包含 Cookie、Authorization 或 API Key 等敏感信息，属于用户明确要求保留的风险。

## 2026-10-30 18:45 修复禁扫目标误匹配

- 变动目录：`pkg/input/provider/list/`
- 变动文件：
  - `hmap.go`：普通 IP 和域名禁扫项按主机名精确匹配；无端口时排除该主机所有端口，指定端口时仅排除对应端口。支持域名大小写和 IPv6 等价地址比较，并保留显式正则及 CIDR 匹配。
  - `hmap_test.go`：增加相邻 IPv4、域名前缀和后缀、端口、URL、IPv6、CIDR 以及显式正则的定向回归测试。
- 修改目的或影响：避免禁扫 `10.10.10.20` 时误排除 `10.10.10.201`，以及域名中的点号或前缀导致其他域名被误排除，同时保持实际禁扫目标生效。

## 2026-10-27 11:51 修复 Flow 模板请求预估低估

- 变动目录：`pkg/tmplexec/`
- 变动文件：`pkg/tmplexec/exec.go`、`pkg/tmplexec/flow/request_count.go`、`pkg/tmplexec/flow/flow_executor.go`、`pkg/tmplexec/flow/flow_internal.go`、`pkg/tmplexec/flow/request_count_test.go`
- 具体修改内容：
  - Flow 模板的 `Requests()` 改为解析 Flow JavaScript，按协议调用、静态数组/对象循环长度和条件分支最大路径计算请求预估；普通模板仍按原有请求基数统计。
  - 对运行时才能确定循环长度的 Flow，在实际调度请求超过静态预估时动态增加进度总请求数，覆盖变量循环和响应驱动的重复执行。
  - 保持离线 HTTP 请求在 Flow 中映射到 `http()` 的统计口径一致。
  - 新增静态循环、条件分支、动态循环兜底和运行时动态扩容的回归测试。
- 修改目的或影响：
  - Flow 中同一请求被循环或分支重复调用时，扫描总请求数不再固定停留在单次静态基数，前端进度分母和落盘统计能随实际执行范围修正。
  - 无法静态确定的循环不会被任意放大；执行时发现额外调用后再补齐总量，避免引入虚假的请求预估。

## 2026-10-20 16:09 修复自动指纹技术名称被空格拆分

- 变动目录：`pkg/protocols/common/automaticscan/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/automaticscan_test.go`、`pkg/protocols/common/automaticscan/doc.go`
- 具体修改内容：
  - 统一实时 Wappalyzer 探测与预扫描缓存的技术名称归一化逻辑，继续移除版本号、转换小写和去重，但不再按空格拆分技术名称。
  - 映射后的技术名称同样保留完整词组，使 `Apache HTTP Server` 输出为 `apache http server`，而不是 `apache`、`http`、`server` 三个独立标签。
  - 更新自动扫描包说明，并补充直接归一化与缓存读取场景的回归测试。
- 修改目的或影响：
  - 自动指纹完成日志和后续模版匹配接收到完整、可辨识的技术名称，前端无需猜测拼接被拆散的词组。
  - 单词技术名称、版本号清理、映射和去重行为保持不变。

## 2026-10-09 11:20 修复 offlinehttp 多文件完成度统计

- 变动目录：`pkg/protocols/`
- 变动文件：`pkg/protocols/offlinehttp/request.go`、`pkg/protocols/offlinehttp/request_export_test.go`
- 具体修改内容：
  - 将 offlinehttp 目录或多文件输入的进度推进从“整批完成一次”调整为“每个离线响应文件独立完成一次”。
  - 运行时发现第 2 个及后续离线响应文件时，通过动态增加总请求数补齐完成度分母，避免额外预扫描目录。
  - 每个离线响应文件开始处理时递增 `actual_requests`，成功解析并执行后递增逻辑完成数，打开、读取、超限或解析失败时递增失败完成数。
  - 对没有响应体的导出输入和没有匹配文件的输入补齐跳过完成数，避免基准请求数悬空。
  - 补充 offlinehttp 目录多文件输入的回归测试，验证实际请求数、逻辑完成数和动态总量增量按文件推进。
- 修改目的或影响：
  - 让用户使用目录或多文件 offlinehttp 输入时，扫描动态完成度随文件处理平滑推进，不再等整批处理完才增加一次。
  - 不增加真实网络请求，不改变文件处理并发模型；仅在已发现文件时更新进度统计。

## 2026-10-09 11:00 修复早停场景完成度统计

- 变动目录：`pkg/protocols/`、`pkg/tmplexec/`
- 变动文件：`pkg/protocols/http/http.go`、`pkg/protocols/http/request.go`、`pkg/protocols/http/request_test.go`、`pkg/protocols/headless/request.go`、`pkg/protocols/network/request.go`、`pkg/protocols/network/request_test.go`、`pkg/tmplexec/generic/exec.go`、`pkg/tmplexec/generic/exec_test.go`
- 具体修改内容：
  - 在 HTTP 并发、pipeline 和 race 早停路径中补齐未调度请求的逻辑完成数，补偿只递增 `requests`，不递增 `actual_requests` 或失败数。
  - 将 HTTP race 模式的预估请求数按 `race_count` 统计，使分母与实际 race 重复请求口径一致。
  - 在 Headless payload 迭代命中 `stop-at-first-match` 时补齐剩余 payload 组合的逻辑完成数，并将单请求早停结束视为正常完成。
  - 在 Network 多端口、多地址早停时补齐剩余端口或地址对应的逻辑完成数。
  - 在 generic 模板执行器中，模板级早停跳过后续 protocol request 时补齐剩余请求的逻辑完成数。
  - 补充 HTTP、Network 和 generic 早停完成度回归测试。
- 修改目的或影响：
  - 避免开启 `stop-at-first-match` 后，运行中的动态完成度因剩余计划请求未执行而长期偏低。
  - 保持早停省请求行为不变，不增加真实网络请求或浏览器执行次数；实际请求数仍只统计真实执行尝试。

## 2026-10-08 19:12 修复不可达缓存跳过完成度统计

- 变动目录：`pkg/core/`、`pkg/progress/`、`pkg/protocols/`
- 变动文件：`pkg/core/executors.go`、`pkg/core/executors_test.go`、`pkg/progress/progress.go`、`pkg/progress/progress_test.go`、`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/network/request.go`、`pkg/protocols/network/request_test.go`
- 具体修改内容：
  - 在进度统计中新增跳过逻辑请求的语义化补偿方法，命中不可达缓存时只递增逻辑完成请求数，不递增实际请求数和失败数。
  - 在 executor 层的 HostErrorsCache 跳过路径补齐完成数推进：模板喷洒模式按当前模板请求数补偿，目标喷洒模式按当前目标剩余模板请求数补偿。
  - 在 Network 协议内部命中不可达缓存提前返回的路径补齐完成数推进，覆盖目标级、payload 级和单次连接前的跳过场景。
  - 补充 executor、progress 和 network 回归测试，验证 HostErrorsCache 跳过不会导致动态完成度偏低。
- 修改目的或影响：
  - 让扫描运行中被 HostErrorsCache 判定不可达后跳过的计划请求仍计入“逻辑已完成请求数”，避免暂停、失败或取消时前端完成度长期低于实际处理进度。
  - 保持“实际请求数”只统计真实执行尝试，不把缓存跳过计入实际发包或失败请求。

## 2026-10-08 16:20 修复 HTTP 回退重试实际请求数统计

- 变动目录：`pkg/protocols/`
- 变动文件：`pkg/protocols/http/request.go`
- 具体修改内容：
  - 在 HTTP-to-HTTPS 自动修正失败并回退 HTTP 重试前，补充递增 `actual_requests`。
- 修改目的或影响：
  - 让 HTTP 协议的“实际请求数”覆盖因端口协议误判触发的第二次真实请求尝试，避免回退重试场景下实际请求数少计 1 次。

## 2026-10-08 16:13 补齐非 HTTP 协议实际请求数统计

- 变动目录：`pkg/protocols/`
- 变动文件：`pkg/protocols/dns/request.go`、`pkg/protocols/network/request.go`、`pkg/protocols/headless/request.go`、`pkg/protocols/websocket/websocket.go`、`pkg/protocols/javascript/js.go`、`pkg/protocols/file/request.go`、`pkg/protocols/offlinehttp/request.go`、`pkg/protocols/ssl/ssl.go`、`pkg/protocols/code/code.go`
- 具体修改内容：
  - 在 DNS、Network、Headless、Websocket、JavaScript、File、OfflineHTTP、SSL 和 Code 协议实际开始发起网络连接、浏览器执行、脚本执行、文件处理或代码执行时递增 `actual_requests`。
  - 修正 JavaScript precondition 仅在 debug 场景递增逻辑完成数的问题，确保 precondition 执行后按实际执行结果推进完成计数。
  - 修正 SSL 协议成功执行后未递增逻辑完成数的问题，避免 SSL 请求已执行但进度完成数不推进。
- 修改目的或影响：
  - 让前端动态展示的“实际请求数”不再只覆盖 HTTP 和自动 Wappalyzer 探测，混合协议或非 HTTP 扫描任务也能反映真实执行过的协议请求数量。
  - 降低最终 `real_requests` 被低估、请求节省数量被高估的概率，使实际请求数、逻辑完成数和扫描结果落库口径更加一致。

## 2026-10-08 12:17 修复 SSL 聚类请求数统计

- 变动目录：`pkg/templates/`
- 变动文件：`pkg/templates/cluster.go`、`pkg/templates/cluster_test.go`
- 具体修改内容：
  - 在 `pkg/templates/cluster.go` 中将聚类模板的 `TotalRequests` 统计改为同时包含 HTTP、DNS 和 SSL 请求，避免 SSL 模板聚类后请求数被记为 0。
  - 在 `pkg/templates/cluster_test.go` 中新增 SSL 模板聚类回归测试，验证两个相同 SSL 请求聚类后总请求数仍保留为 1。
- 修改目的或影响：
  - 修复 SSL 模板参与聚类时 `total_requests` 被低估的问题，让预估总请求数、进度分母和请求节省统计与实际逻辑执行范围保持一致。

## 2026-09-30 预估请求数增加模板聚类前基准

- 变动目录：`pkg/core/`、`pkg/progress/`、`pkg/protocols/common/automaticscan/`、`server/internal/model/`、`server/internal/pkg/scanruntime/`、`server/internal/repository/`、`server/internal/service/`、`docs/SQL/`、根目录文档
- 变动文件：
  - `pkg/core/execute_options.go`：普通扫描在完成目标过滤和模板聚类后，继续用聚类后请求数初始化动态进度，同时向进度统计发布聚类前请求基准。
  - `pkg/progress/progress.go`：新增 `pre_cluster_total` 统计字段；Workflow 动态请求同时计入聚类前基准，并通过 stats-json 输出。
  - `pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/util.go`：自动扫描分别记录指纹模板和按目标映射后的漏洞模板聚类前请求数；非 HTTP 目标先过滤 HTTP/Headless 模板，再计算基准，避免将未执行请求计入节省量。
  - `server/internal/pkg/scanruntime/runtime.go`：解析、合并、恢复并持久化 `pre_cluster_total_requests`，但进度百分比仍使用聚类后 `total_requests`。
  - `server/internal/service/scan_task_asset_domain.go`：主动指纹子进程同步聚类前请求统计；扫描前 Wappalyzer 请求继续同时计入总量和聚类前基准。
  - `server/internal/model/entity/scan_task_result.go`、`server/internal/model/dto/scan_task.go`：增加聚类前预估请求数字段。
  - `server/internal/repository/scan_task_repository.go`：`saved_requests` 改为使用聚类前预估请求数减实际请求数；历史记录无新字段时回退到旧 `total_requests`，任务列表同步返回该字段。
  - `server/internal/service/scan_task_service.go`：贯通运行时汇总、暂停恢复、结果入库和任务列表的聚类前请求基准。
  - `docs/SQL/create_manscan_task_results.sql`、`docs/SQL/alter_manscan_task_results_add_pre_cluster_total_requests.sql`：新增建表字段和存量数据库升级 SQL。
  - `server/API.md`：补充动态进度、任务列表和 `saved_requests` 的新字段及统计口径。
  - `pkg/core/executors_test.go`、`pkg/progress/progress_test.go`、`server/internal/pkg/scanruntime/runtime_test.go`、`server/internal/repository/scan_task_repository_test.go`、`server/internal/service/scan_task_asset_domain_test.go`：补充普通扫描基准发布、stats-json 聚类前基准、主动指纹统计合并、历史任务回退和失败任务排除回归测试。
- 修改目的或影响：
  - 保持动态进度使用聚类后的实际执行总量，避免模板聚类后进度无法达到真实执行进度。
  - 让成功任务的节省请求数包含模板聚类、缓存和其他未实际发出的请求，且基准与当前目标过滤和模板执行范围一致。
  - 已有任务仍可通过旧 `total_requests` 计算节省量；部署前需执行新增的 `ALTER TABLE` 脚本。

## 2026-09-30 15:34 修复非 HTTP 目标实际漏洞模版数量统计

- 变动目录：`pkg/core/`、根目录文档、`server/`
- 变动文件：`pkg/core/execute_options.go`、`pkg/core/executors_test.go`、`server/API.md`
- 具体修改内容：
  - 在 `pkg/core/execute_options.go` 中根据扫描前域名指纹缓存统计目标可执行性：当目标确认 `http_alive=false` 时，HTTP、Headless 以及包含 HTTP/Headless 请求的模版不再计入实际漏洞模版数量。
  - 普通扫描的模版数量按至少一个目标可执行的唯一模版 ID（无 ID 时使用路径或实例）统计；混合 HTTP 与非 HTTP 目标时保留对 HTTP 目标仍可执行的模版。
  - 同步修正逻辑请求总量，扣除非 HTTP 目标上实际跳过的 HTTP 模版请求，避免插件数量和进度总量口径不一致。
  - 在 `pkg/core/executors_test.go` 中补充全非 HTTP 目标、混合目标、重复模版 ID 和实际进度初始化的回归测试。
  - 在 `server/API.md` 中补充 `progress.templates` 与 `task.plugin_count` 的实际可执行模版统计口径。
- 修改目的或影响：
  - 修复非 HTTP 目标仍显示 scanner 全局加载模版数的问题。类似任务 203 的场景不会再把未执行的 HTTP 漏洞模版计入“实际漏洞插件数量”。
  - 不改变已有执行阶段过滤逻辑；只让进度模版数和逻辑请求总量与实际执行范围保持一致。

## 2026-09-29 11:09 自动指纹识别空结果显示未发现

- 变动目录：`pkg/protocols/common/automaticscan/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/automaticscan_test.go`
- 具体修改内容：
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中调整自动指纹识别完成日志的 tags 展示逻辑：当最终没有任何识别结果时，输出 `<target> 已完成自动指纹识别：未发现`，不再在冒号后保留空内容。
  - 在 `pkg/protocols/common/automaticscan/automaticscan_test.go` 中新增日志 tags 文案格式回归测试，覆盖非空 tags、nil tags 和空切片场景。
- 修改目的或影响：
  - 前端扫描日志在目标未识别到指纹时能够展示明确的“未发现”，避免出现空白结果造成理解困惑。
  - 这次修改只影响自动指纹识别日志文案，不改变指纹识别、模版选择和漏洞扫描执行逻辑。

## 2026-09-28 20:40 非 HTTP 服务漏洞探测跳过 HTTP 模版

- 变动目录：`pkg/protocols/common/assetdomainfingerprint/`、`pkg/protocols/common/automaticscan/`、`pkg/protocols/`、`pkg/core/`、`internal/runner/`、`internal/server/`、`lib/`
- 变动文件：`pkg/protocols/common/assetdomainfingerprint/cache.go`、`pkg/protocols/common/assetdomainfingerprint/cache_test.go`、`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/automaticscan_test.go`、`pkg/protocols/protocols.go`、`pkg/core/executors.go`、`pkg/core/executors_test.go`、`internal/runner/runner.go`、`internal/server/nuclei_sdk.go`、`lib/sdk_private.go`
- 具体修改内容：
  - 新增 `pkg/protocols/common/assetdomainfingerprint/cache.go`，统一封装扫描前域名指纹缓存读取、目标 key 归一化、组件去重和 `http_alive=false` 判断逻辑。
  - 在 `pkg/protocols/protocols.go` 的执行器配置中新增 `AssetDomainFingerprintCache` 字段，并在配置复制和新引擎配置应用时保留该缓存。
  - 在 `internal/runner/runner.go`、`internal/server/nuclei_sdk.go`、`lib/sdk_private.go` 中从 `MANSCAN_ASSET_DOMAIN_FINGERPRINT_CACHE` 加载扫描前指纹缓存并传入执行器。
  - 在 `pkg/core/executors.go` 中为普通漏洞扫描执行路径增加 HTTP/headless 模版跳过逻辑：当目标命中 `http_alive=false` 缓存时，不再对该目标执行 HTTP 协议和 headless 协议漏洞模版，非 HTTP 协议模版继续执行。
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中复用公共缓存实现；自动模版映射命中 `http_alive=false` 时，加载出的漏洞模版会先过滤 HTTP/headless 模版，执行阶段仍由核心执行器兜底跳过。
  - 补充缓存读取、自动模版映射过滤和普通执行器跳过 HTTP 漏洞模版的回归测试。
- 修改目的或影响：
  - 非 HTTP 服务在漏洞探测阶段不会再因为 HTTP 协议漏洞模版产生无效请求；无论是否开启自动模版映射，已确认 HTTP 不存活的目标都会跳过 HTTP/headless 漏洞模版。
  - 已确认 HTTP 不存活的目标仍会继续执行 network、ssl、dns 等非 HTTP 协议漏洞模版，避免把非 HTTP 服务整体跳过。

## 2026-09-28 16:33 HTTP 不存活目标保留非 HTTP 指纹识别

- 变动目录：`pkg/protocols/common/automaticscan/`、`server/internal/service/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/automaticscan_test.go`、`server/internal/service/scan_task_asset_domain.go`、`server/internal/service/scan_task_asset_domain_test.go`、`server/internal/service/scan_task_service_test.go`
- 具体修改内容：
  - 在 `server/internal/service/scan_task_asset_domain.go` 中为扫描前 HTTP 探测不存活的目标保留原始输入作为非 HTTP 主动指纹目标，并写入 `http_alive=false` 的指纹缓存标记。
  - 非自动扫描场景下，HTTP 存活目标继续按原逻辑执行完整 `tech,detect,favicon` 主动指纹；HTTP 不存活目标额外执行一次排除 `http,headless` 协议的主动指纹子进程，用于覆盖 TCP/MySQL 等非 HTTP 服务识别。
  - 非自动扫描的请求总量由两个主动指纹子进程分别上报并累计：存活目标按全量指纹模板统计，不存活目标按排除 HTTP/headless 后的模板统计，再与主漏洞扫描请求总量合并，避免将不存活目标按 HTTP 全量模板重复估算。
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中读取 `http_alive` 缓存状态；自动扫描命中 HTTP 不存活缓存时跳过重复 Wappalyzer 请求，并在 detection templates 阶段过滤 HTTP/headless 指纹模板，避免无效 HTTP 请求。
  - 调整自动扫描请求总量估算，使 HTTP 不存活目标不再计入被过滤掉的 HTTP/headless detection templates 请求数。
  - 补充服务端前置探测、主动指纹 CLI 参数和自动扫描缓存/模板过滤的回归测试。
- 修改目的或影响：
  - HTTP 探测失败不再导致非自动扫描完全跳过该目标的主动指纹识别，非 HTTP 服务仍可通过对应协议指纹模板识别组件。
  - 自动扫描在已确认 HTTP 不存活的目标上不再继续执行 HTTP 指纹探测模板，减少无谓请求，同时保留非 HTTP 指纹识别和后续按识别结果映射漏洞模板的能力。

## 2026-09-24 15:23 主动指纹结果携带原始输入上下文

- 变动目录：`pkg/output/`、`pkg/protocols/http/`
- 变动文件：`pkg/output/output.go`、`pkg/protocols/http/operators.go`、`pkg/protocols/http/operators_test.go`
- 具体修改内容：
  - 在 `pkg/output/output.go` 的 `ResultEvent` 中新增 `input` JSON 字段，用于输出产生当前命中结果的原始扫描输入。
  - 在 `pkg/protocols/http/operators.go` 中将 HTTP 协议执行时的 `MetaInput.Input` 写入内部事件，并在 HTTP 结果事件生成时透传到 `ResultEvent.Input`。
  - 在 `pkg/protocols/http/operators_test.go` 中补充断言，验证 HTTP DSL 事件和最终结果事件都会保留原始输入目标。
- 修改目的或影响：
  - 主动指纹扫描结果可以同时保留原始输入目标与最终命中地址，服务端组件入库无需仅依赖 `matched-at` 反推原始资产。
  - 多个原始目标跳转到同一个公共登录页或网关时，组件结果可优先按每条结果的 `input` 字段关联回对应原始目标，降低跨目标错误归属风险。

## 2026-09-23 19:10 域名组件自动更新复用预探测指纹

- 变动目录：`pkg/protocols/common/automaticscan/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/automaticscan_test.go`
- 具体修改内容：
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中新增扫描前域名资产指纹缓存读取能力，通过 `MANSCAN_ASSET_DOMAIN_FINGERPRINT_CACHE` 读取服务端预探测阶段写出的组件结果。
  - 自动模版映射阶段命中缓存时复用预探测 Wappalyzer 组件生成 tags，跳过重复的 Wappalyzer HTTP 请求；检测模版仍照常执行，用于补充指纹模版 tag、matcher name 和 extractor 结果。
  - 调整自动扫描总请求数估算，命中缓存的目标不再计入 Wappalyzer 请求数，避免前端进度总量偏大。
  - 在 `pkg/protocols/common/automaticscan/automaticscan_test.go` 中新增缓存加载回归测试，覆盖 URL、domain endpoint key 以及空组件缓存仍代表已完成 Wappalyzer 探测的场景。
- 修改目的或影响：
  - 域名资产存活探测已做过 Wappalyzer 指纹识别时，自动模版映射不再重复发起同类请求，降低大批量扫描时的额外网络开销。
  - 保留原有检测模版识别链路，确保自动模版映射仍能使用模板 tag、matcher name 和提取结果补充最终 tags。

## 2026-09-21 18:44 合并远程 nuclei dev 到 upstream

- 变动目录：`.github/`、`cmd/`、`internal/`、`lib/`、`pkg/`，以及根目录配置与说明文件。
- 变动文件：
  - 根目录：`.gitignore`、`.sops.yaml`、`SECURITY_CONTEXT.md`、`go.mod`、`go.sum`。
  - `.github/workflows/`：新增 `security-context.yml`。
  - `cmd/nuclei/`：更新 `main.go`、benchmark 与 storage/auth/leak/max-time 测试，新增 leak 测试数据。
  - `internal/configuration/`、`internal/runner/`、`internal/server/`、`internal/tests/`：合入远程 flags/profile/path、runner 目录与 preflight、server proxy/scope、集成测试和测试工具更新。
  - `lib/`：合入 SDK、多引擎、ignore file、parser lifecycle、result callback 和规模回归测试更新。
  - `pkg/`：合入 catalog/config/index/loader、installer、templates、protocols、js libs、fuzz、input、output、reporting、tmplexec、types、utils 等远程更新与测试数据。
- 具体修改内容：
  - 将远程 `nuclei/dev` 最新提交 `d47ace7701e223de5532e70bc50abdc7e7c0e91d` 合并到本地 `upstream`，并完成冲突处理。
  - 将远程新增或恢复的原仓库内部 import 统一本地化为 `ManScan/...`，避免重新依赖 `github.com/projectdiscovery/nuclei/v3` 内部模块路径。
  - 保留 ManScan 默认 `data/` 运行目录、默认关闭更新检查、简化更新提示、模板签名验证绕过、`.nuclei-ignore` 配置目录自愈、自动扫描进度/日志增强、暂停恢复先保存再关闭等二开行为。
  - 按 ManScan 本地策略调整远程新增测试：未签名模板不再按远程默认策略拒绝，active ignore 文件继续使用 `data/config/.nuclei-ignore`，默认索引缓存继续落到 `data/cache`。
  - 新增合并说明文档 `docs/remote-merge-updates/2026-09-21-upstream-merge.md`，记录来源、目标、冲突处理、import 本地化、验证结果和保留风险。
- 修改目的或影响：
  - 在本地 `upstream` 分支吸收远程 nuclei dev 分支最新功能、依赖升级、安全上下文、协议能力和测试覆盖。
  - 保护 ManScan 既有二开运行行为，避免远程默认配置覆盖本地数据目录、更新策略、模板加载策略、自动扫描统计和暂停恢复语义。
  - 重点测试集合已通过；全量 `go test ./...` 仍受外部 DNS 示例和 headless 时序影响，详见本次合并文档。

## 2026-09-21 16:52 输出自动模版映射加载数量

- 变动目录：`pkg/protocols/common/automaticscan/`、`server/internal/pkg/scanruntime/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`server/internal/pkg/scanruntime/runtime.go`、`server/internal/pkg/scanruntime/runtime_test.go`
- 具体修改内容：
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中，自动指纹识别 tags 日志输出后，完成漏洞模版加载时新增当前目标加载数量日志，格式为 `<target> 已加载漏洞模版数量：<count>`。
  - 在 `server/internal/pkg/scanruntime/runtime.go` 中扩展自动模版映射 info 日志解析，使漏洞模版加载数量日志可以进入前端扫描日志事件流。
  - 在 `server/internal/pkg/scanruntime/runtime_test.go` 中新增回归测试，验证加载数量日志会被捕获并保留完整目标和数量。
- 修改目的或影响：
  - 自动模版映射场景下，前端在看到“已完成自动指纹识别”之后，可以继续看到当前目标实际加载的漏洞模版数量。
  - 这次修改只增加日志输出和日志解析，不改变指纹识别、模版选择、扫描并发和漏洞模版执行逻辑。

## 2026-09-10 修复自动模版映射实际漏洞插件数量不展示

- 变动目录：`pkg/progress/`、`pkg/protocols/common/automaticscan/`
- 变动文件：`pkg/progress/progress.go`、`pkg/protocols/common/automaticscan/automaticscan.go`
- 具体修改内容：
  - 在 `pkg/progress/progress.go` 中将模板数量从不可变静态字段改为原子计数器，并新增可选的 `SetTemplateCount` 能力，使扫描运行期间可以安全更新实际漏洞模板数量。
  - 在 `pkg/progress/progress.go` 的普通进度和 `stats-json` 输出中兼容读取模板计数器及旧静态字段，保证已有自定义进度实现不受影响。
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中汇总所有目标映射出的漏洞模板 ID 并去重，在指纹映射全部完成、预估总请求数发布后同步写入实际漏洞插件数量。
- 修改目的或影响：
  - 开启自动模板映射时，前端详情页的“实际漏洞插件数量”不再固定显示为空或 `0`，多目标扫描也不会因同一模板命中多个目标而重复计数。
  - 仅增加一次映射结果汇总和原子计数更新，不增加漏洞模板执行请求，不改变扫描并发、限速和扫描速度。

## 2026-09-10 修复自动模版映射分阶段进度统计

- 变动目录：`pkg/progress/`、`pkg/protocols/common/automaticscan/`、`internal/tests/testutils/`、`server/internal/pkg/scanruntime/`、`server/internal/service/`、`server/`
- 变动文件：`pkg/progress/progress.go`、`pkg/progress/progress_test.go`、`pkg/protocols/common/automaticscan/automaticscan.go`、`internal/tests/testutils/testutils.go`、`server/internal/pkg/scanruntime/runtime.go`、`server/internal/pkg/scanruntime/runtime_test.go`、`server/internal/service/scan_task_service.go`、`server/API.md`
- 具体修改内容：
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中将自动扫描改为按目标流水线执行：单个目标完成指纹识别与模版映射后立即启动漏洞模版，其他目标继续并行指纹识别；全部目标完成映射后再汇总指纹请求和映射模版请求得到预估总量。
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中让漏洞识别阶段复用外层真实进度对象，并屏蔽 inner engine 的重复初始化，避免请求统计被覆盖或重复初始化。
  - 在 `pkg/progress/progress.go` 中增加“总请求数已确定”状态，去除 `total=0` 时将当前 requests 伪装成 total 的兜底；总量未知时 stats-json 不再输出 total 和 percent。
  - 在 `pkg/progress/progress.go` 中补充自动指纹 Wappalyzer 请求的逻辑请求和实际请求计数，使预估总量与已完成请求使用同一统计口径。
  - 在 `pkg/protocols/common/automaticscan/automaticscan.go` 中为漏洞阶段的动态 `AddToTotal` 增加汇总闸门，先缓存目标级动态增量，待全部目标映射完成后随全局预估值一次性发布，避免单个目标提前把状态切换为已计算。
  - 在 `server/internal/pkg/scanruntime/runtime.go` 中自定义进度快照序列化：总量未知时省略总量和完成度，已确定总量后即使完成度为 `0` 也保留字段。
  - 在 `server/internal/pkg/scanruntime/runtime.go` 中让 `calculating` 到 `running` 的状态切换绕过进度节流，确保总量刚确定时 SSE 能立即通知前端。
  - 在 `internal/tests/testutils/testutils.go` 中同步补齐进度桩的总量设置方法；总量设置采用可选能力探测，未实现该方法的外部进度实现仍兼容并回退到增量统计。
  - 在 `pkg/progress/progress_test.go`、`server/internal/pkg/scanruntime/runtime_test.go` 中新增总量未知、总量切换和已知零完成度的回归测试。
  - 修改目的或影响：
  - 指纹识别阶段前端不再被错误地推进到 100%，而是保持 `calculating` 状态并继续输出“扫描进度更新”；全部指纹映射完成后才展示稳定的预估总请求数和漏洞识别完成度。
  - 保留指纹识别与漏洞识别的流水线并行能力，不额外执行探测请求；漏洞模版请求仍按原有并发和限速配置执行。

## 2026-09-09 18:46 过滤自动识别阶段的 detect 标签

- 变动目录：`pkg/protocols/common/automaticscan/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`pkg/protocols/common/automaticscan/automaticscan_test.go`
- 具体修改内容：
  - 在自动指纹识别结果输出和最终漏洞模版加载前统一移除 `detect` 标签，避免前端展示内部识别标签，也避免将其作为模版选择条件。
  - 当过滤后没有可执行的漏洞标签时直接跳过后续漏洞模版加载，并新增大小写不敏感的过滤回归测试。
- 修改目的或影响：
  - 防止 `detect` 标签出现在前端自动识别日志中或扩大最终漏洞模版选择范围。

## 2026-09-09 18:46 当前目标写入自动指纹识别 tags 日志

- 变动目录：`pkg/protocols/common/automaticscan/`、`server/internal/pkg/scanruntime/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`server/internal/pkg/scanruntime/runtime.go`、`server/internal/pkg/scanruntime/runtime_test.go`
- 具体修改内容：
  - 将自动指纹识别完成日志中的固定文案“目标”替换为当前扫描目标，输出格式调整为 `<target> 已完成自动指纹识别：<tags>`。
  - 更新服务端日志解析逻辑，识别带实际目标前缀的自动指纹识别消息，并拒绝缺少目标的无效消息。
  - 更新回归测试，验证前端事件保留实际目标和 tags 内容。
- 修改目的或影响：
  - 修复前端自动模版映射 tags 结果无法区分具体扫描目标的问题，让多目标扫描时每条 tags 结果都能准确对应到本次扫描目标。

## 2026-09-09 14:28 自动扫描完成指纹识别后向前端输出 tags

- 变动目录：`pkg/protocols/common/automaticscan/`、`server/internal/pkg/scanruntime/`
- 变动文件：`pkg/protocols/common/automaticscan/automaticscan.go`、`server/internal/pkg/scanruntime/runtime.go`、`server/internal/pkg/scanruntime/runtime_test.go`
- 具体修改内容：
  - 在自动扫描完成 Wappalyzer 和指纹探测模版执行、合并并去重最终 tags 后，新增一条 info 日志，输出格式为 `目标已完成自动指纹识别：<tags>`。
  - 使用执行器配置中的 `Info()` logger 输出，并将日志放在最终模版加载前且不受 `VerboseVerbose` 开关限制，确保服务端扫描运行时能够解析并推送到前端。
  - 当目标未识别到任何 tags 时也输出空 tags 日志，然后继续执行原有的跳过自动扫描逻辑。
  - 在 `server/internal/pkg/scanruntime/runtime.go` 中仅将该指定 info 日志转成前端 `info` 事件，并去除 `[INF]`/`[INFO]` 前缀；其它普通 info 日志继续保持原有过滤行为。
  - 在 `server/internal/pkg/scanruntime/runtime_test.go` 中新增回归测试，验证自动指纹识别 info 日志能够被捕获并保留完整 tags 内容。
- 修改目的或影响：
  - 让前端能够在自动指纹识别结束后及时看到当前目标最终用于模版匹配的 tags。
  - 不改变 tags 的识别、过滤、去重和最终模版加载行为，也不增加其它引擎 info 日志的前端噪音。

## 2026-09-03 15:48 将 HTTP 状态码统计改为可被前端日志捕获

- 变动目录：`pkg/output/stats/`
- 变动文件：`pkg/output/stats/stats.go`、`pkg/output/stats/stats_test.go`
- 具体修改内容：
  - 在 `pkg/output/stats/stats.go` 的 `DisplayTopStats` 中，将 `Top Status Codes`、`Top Errors`、`WAF Detections` 三段统计输出统一改为以 `[INF]` 前缀打印，保留原有统计内容和颜色展示方式。
  - 这样扫描任务在结束时输出的统计摘要会被 `server/internal/pkg/scanruntime` 的日志解析器识别为普通 info 日志，从而进入前端的扫描日志事件流。
  - 在 `pkg/output/stats/stats_test.go` 中新增回归测试，验证状态码统计输出确实包含 `[INF]` 前缀和状态码计数，避免后续再次改回普通 `fmt.Printf` 后前端日志看不到这段摘要。
- 修改目的或影响：
  - 让开启 `HTTPStats` 后的统计摘要不再只停留在终端，而是能够进入扫描任务前端日志。
  - 这次修改只改变统计摘要的输出格式，不影响状态码统计、WAF 统计和错误统计本身的计数逻辑。

## 2026-09-02 10:43 记录漏洞详情中的完整 POC 请求链

- 变动目录：`pkg/protocols/http/`
- 变动文件：`pkg/protocols/http/operators.go`、`pkg/protocols/http/operators_test.go`
- 具体修改内容：
  - 在 `pkg/protocols/http/operators.go` 中新增 POC 历史请求/响应的汇总逻辑，优先收集 `request_1`、`request_2`、`response_1`、`response_2` 这类带序号的历史字段，并将其序列化成 JSON 对象写入 `ResultEvent.Request` 和 `ResultEvent.Response`，对象内部只保留 `1`、`2` 这类编号键。
  - 保留单请求场景的兼容行为：即使只有一次请求，也会以 `request` / `response` 容器中的 `1` 号键落入结果 JSON，便于后端保存时继续保持结构化。
  - 在 `pkg/protocols/http/operators_test.go` 中新增回归测试，覆盖多请求 POC 场景下结果事件会输出完整的编号历史字段，确保历史链路不会再次被覆盖。
- 修改目的或影响：
  - 修复漏洞详情页中的 `detail.request` 和 `detail.response` 只保存最后一个请求/响应的问题，让多步骤 POC 的完整交互链都能落到后端存储和前端展示中。
  - 这次调整只影响 HTTP 结果事件的历史表达方式，不改变普通单请求模板的扫描逻辑和匹配行为。

## 2026-08-27 13:16 修复暂停恢复后断点与状态切换失真

- 变动目录：`cmd/nuclei/`、`internal/runner/`
- 变动文件：`cmd/nuclei/main.go`、`internal/runner/runner.go`
- 具体修改内容：
  - 在 `cmd/nuclei/main.go` 中调整 Ctrl+C 的收尾顺序，先调用 `SaveResumeConfig()` 写出断点文件，再执行 `Runner.Close()` 关闭运行器资源，避免暂停时因先关闭 dialer、项目文件或输出写入器而把未完成模板误判成已完成。
  - 在 `internal/runner/runner.go` 中，当命中已有 `resume` 文件并进入恢复模式时，强制关闭模板聚类，避免恢复后的模板 ID 和聚类映射重新洗牌，导致断点窗口失真、后半段模板被跳过。
- 修改目的或影响：
  - 修复扫描任务暂停后继续执行时，因关闭顺序不当和恢复时仍启用聚类导致的漏扫问题。
  - 让恢复扫描保持和断点文件一致的模板顺序与执行边界，减少恢复后“总请求数偏少、漏洞数量明显少于完整扫描”的情况。
  - 这次调整只影响 CLI/runner 恢复链路，不改变正常新扫描的聚类与缓存策略，因此不会拖慢未恢复任务的扫描速度。

## 2026-08-27 12:52 修复暂停恢复断点漏扫

- 变动目录：`pkg/core/`、`pkg/types/`
- 变动文件：`pkg/core/executors.go`、`pkg/core/executors_test.go`、`pkg/types/resume.go`、`pkg/types/resume_test.go`
- 具体修改内容：
  - 在 `pkg/core/executors.go` 中调整模板执行断点维护逻辑：当扫描上下文因暂停或取消结束时，不再清理正在执行的 target 的 `inFlight` 记录，避免保存 `resume.cfg` 时丢失未完成目标。
  - 在 `pkg/core/executors.go` 中增加上下文取消判断，只有模板完整执行结束时才将模板标记为 `Completed=true`，防止暂停时把未完成模板误判为已完成。
  - 在 `pkg/core/executors.go` 中跳过 host-error 目标时继续推进 target 索引，保证后续断点位置不被跳过分支打乱。
  - 在 `pkg/types/resume.go` 中修复 resume 配置编译逻辑：当模板未完成但 `inFlight` 为空时，按保守重扫处理，不再把 `SkipUnder` 保持为 `math.MaxUint32` 导致恢复后跳过所有 target。
  - 在 `pkg/core/executors_test.go` 中新增取消时保留 `inFlight` 且不标记完成的回归测试。
  - 新增 `pkg/types/resume_test.go`，覆盖未完成空断点窗口应重扫而不是全跳过的场景。
- 修改目的或影响：
  - 修复扫描任务暂停后继续扫描可能漏扫的问题，避免任务恢复后显示成功但漏洞数量少于完整扫描结果。
  - 对断点不完整的情况采用“宁可重扫，不可漏扫”的策略，可能在极端暂停时多执行少量请求，但不会改变正常扫描的并发、限速和模板调度逻辑。
  - 提升暂停恢复后进度、实际请求数和漏洞统计的可信度，减少任务 51 这类恢复后命中数量明显偏少的问题。

## 2026-06-09 16:24 本地模块名切换为 ManScan

- 变动目录：全目录
- 具体修改内容：
  - 将 `go.mod` 的模块声明从 `github.com/projectdiscovery/nuclei/v3` 改为本地模块名 `ManScan`。
  - 将所有 Go 源码、测试代码、示例代码、JS 绑定生成代码以及相关模板中的内部导入路径，从 `github.com/projectdiscovery/nuclei/v3/...` 统一替换为 `ManScan/...`。
  - 同步调整 `lib/README.md` 中展示的库导入示例路径，避免文档中的示例仍然指向旧模块名。
- 修改目的或影响：
  - 让仓库作为本地模块 `ManScan` 编译时，内部包引用能够直接解析到当前工作区，避免继续引用旧的 `github.com/projectdiscovery/nuclei/v3` 路径导致构建或测试报错。
  - 这次变更主要是模块路径层面的统一替换，不涉及业务逻辑调整，但会影响所有依赖仓库内部包路径的源码、测试、示例与文档引用方式。

## 2026-06-09 16:42 默认关闭更新检查并移除更新提示

- 变动目录：`pkg/catalog/config/`、`internal/runner/`
- 变动文件：`pkg/catalog/config/nucleiconfig.go`、`internal/runner/runner.go`
- 具体修改内容：
  - 在 `pkg/catalog/config/nucleiconfig.go` 中调整 `DefaultConfig` 初始化逻辑，将 `disableUpdates` 默认设为 `true`，使 `ManScan` 启动时默认不执行引擎更新检查和模板更新检查。
  - 在 `internal/runner/runner.go` 中移除启动阶段输出的 `nuclei` 与 `nuclei-templates` 版本更新提示，避免默认关闭更新检查后仍向终端输出更新相关提醒文案。
- 修改目的或影响：
  - 让 `ManScan` 在默认配置下不再自动检查程序更新与模板更新，减少启动时的外部更新行为。
  - 避免默认禁用更新检查后仍出现更新相关提示，保持终端输出更干净，同时不影响用户显式执行更新相关参数时的原有能力。

## 2026-06-09 18:09 取消模版签名验证

- 变动目录：`pkg/templates/`
- 变动文件：`pkg/templates/compile.go`
- 具体修改内容：
  - 在模板编译阶段的 `applyTemplateVerification` 中直接将模板标记为已验证，不再执行默认签名校验器和缓存签名校验结果的分支。
  - 保留原有模板加载、编译与执行链路，仅通过复用现有 `Verified` 判定结果，让普通协议模板、带请求签名的模板以及 `code` 协议模板不再因为未签名或签名不匹配被拦截。
  - 同时继续保留原始模板内容到 `RawTemplate`，避免影响后续依赖原模板内容的输出能力。
- 修改目的或影响：
  - 用最小代码改动关闭模板签名验证逻辑，覆盖普通协议和 `code` 协议模板的加载限制。
  - `DisableUnsignedTemplates`、请求签名模板校验限制以及 `code` 模板未签名拦截会因模板恒为“已验证”而失效，后续执行时不再出现对应跳过行为。

## 2026-06-09 19:31 默认运行数据统一迁移到 data 目录

- 变动目录：`cmd/nuclei/`、`internal/runner/`、`lib/`、`pkg/catalog/config/`、`pkg/output/`、`pkg/protocols/headless/engine/`、`pkg/reporting/`、`pkg/scan/events/`、`pkg/types/`
- 变动文件：`cmd/nuclei/main.go`、`internal/runner/options.go`、`internal/runner/runner.go`、`lib/sdk_private.go`、`pkg/catalog/config/datadir.go`、`pkg/catalog/config/nucleiconfig.go`、`pkg/output/file_output_writer.go`、`pkg/protocols/headless/engine/engine.go`、`pkg/reporting/dedupe/dedupe.go`、`pkg/reporting/exporters/jsonexporter/jsonexporter.go`、`pkg/reporting/exporters/jsonl/jsonl.go`、`pkg/reporting/exporters/markdown/markdown.go`、`pkg/reporting/exporters/pdf/pdf.go`、`pkg/reporting/exporters/sarif/sarif.go`、`pkg/scan/events/stats_build.go`、`pkg/types/resume.go`
- 具体修改内容：
  - 在 `pkg/catalog/config/datadir.go` 中新增统一的数据目录定位工具，将项目运行期默认数据根目录固定为仓库根目录下的 `data/`，并为 `config`、`cache`、`templates`、`tmp`、`project`、`responses`、`reports`、`stats` 等子目录提供统一路径函数。
  - 在 `pkg/catalog/config/nucleiconfig.go` 中将默认配置目录、缓存目录和模板目录迁移到 `data/config/`、`data/cache/`、`data/templates/`，并调整 `.nuclei-ignore` 的初始化逻辑为优先迁移旧系统配置中的 ignore 文件，否则在新目录下创建默认空文件。
  - 在 `internal/runner/options.go`、`cmd/nuclei/main.go`、`pkg/types/resume.go` 中将默认响应落盘目录、项目缓存目录、resume 文件目录、crash resume 文件目录、inline secrets 临时目录统一迁移到 `data/responses/`、`data/project/`、`data/cache/resume/`、`data/cache/crash/`、`data/tmp/secrets/`。
  - 在 `internal/runner/runner.go` 和 `lib/sdk_private.go` 中将 CLI 和 SDK 运行时临时目录迁移到 `data/tmp/runtime/`，并在 `pkg/protocols/headless/engine/engine.go` 中将 headless 浏览器的用户数据目录迁移到 `data/tmp/headless/`。
  - 在 `pkg/reporting/dedupe/dedupe.go`、`pkg/reporting/exporters/jsonexporter/jsonexporter.go`、`pkg/reporting/exporters/jsonl/jsonl.go`、`pkg/reporting/exporters/markdown/markdown.go`、`pkg/reporting/exporters/pdf/pdf.go`、`pkg/reporting/exporters/sarif/sarif.go` 中统一导出和去重模块的默认落盘位置，将去重库和默认报告路径迁移到 `data/cache/reporting/` 与 `data/reports/`，并补充父目录自动创建逻辑。
  - 在 `pkg/scan/events/stats_build.go` 中将带 `stats` build tag 的扫描统计目录从当前工作目录迁移到 `data/stats/`。
- 修改目的或影响：
  - 将 `ManScan` 默认运行期产物统一收口到项目根目录 `data/` 下，避免继续分散写入用户家目录、系统临时目录或当前工作目录。
  - 让配置、模板、缓存、临时文件、响应落盘、统计文件和默认报告产物按目录分类管理，便于排查、清理、打包和文档化维护。

## 2026-06-09 19:57 调整 .nuclei-ignore 默认初始化来源

- 变动目录：`pkg/catalog/config/`
- 变动文件：`pkg/catalog/config/nucleiconfig.go`
- 具体修改内容：
  - 在 `pkg/catalog/config/nucleiconfig.go` 中移除从旧系统级配置目录迁移 `.nuclei-ignore` 的兼容逻辑。
  - 将 `.nuclei-ignore` 的默认初始化来源改为 `data/config/.templates-config.json` 当前记录的模板目录；如果该模板目录下存在 `.nuclei-ignore`，则复制到 `data/config/.nuclei-ignore`。
  - 当模板目录中不存在 `.nuclei-ignore` 时，继续在 `data/config/` 下创建一个空的默认 ignore 文件，保证运行期依赖的必需文件始终存在。
- 修改目的或影响：
  - 让 ignore 文件来源与当前项目内 `data/` 目录体系保持一致，不再依赖用户机器上历史遗留的系统级配置目录。
  - 保证模板忽略规则优先跟随当前模板目录配置，同时保留空默认文件兜底，避免首次启动因缺少 ignore 文件而报错。

## 2026-06-09 20:24 修复默认启动未创建 .nuclei-ignore 的初始化漏洞

- 变动目录：`pkg/catalog/config/`
- 变动文件：`pkg/catalog/config/nucleiconfig.go`、`pkg/catalog/config/ignorefile.go`、`pkg/catalog/config/ignorefile_test.go`
- 具体修改内容：
  - 在 `pkg/catalog/config/nucleiconfig.go` 的默认配置初始化流程中，完成模板目录设置后立即执行 `.nuclei-ignore` 补齐逻辑，确保默认启动路径下也会把模板目录中的 ignore 文件复制到 `data/config/`。
  - 在 `pkg/catalog/config/ignorefile.go` 中为 `ReadIgnoreFile()` 增加读取前自愈逻辑；如果 `data/config/.nuclei-ignore` 缺失，会先尝试从当前模板目录补齐，再继续读取。
  - 新增 `pkg/catalog/config/ignorefile_test.go`，覆盖“配置目录缺少 `.nuclei-ignore` 时，读取逻辑会自动从模板目录复制并成功解析”的回归场景。
- 修改目的或影响：
  - 修复默认启动时未经过 `SetConfigDir()` 导致 `.nuclei-ignore` 不会自动创建的问题。
  - 即使后续有人手动删除 `data/config/.nuclei-ignore`，运行时读取也会先自愈再继续，避免再次出现文件不存在错误。

## 2026-06-22 17:01 提前输出扫描预估总请求数

- 变动目录：`pkg/progress/`
- 变动文件：`pkg/progress/progress.go`
- 具体修改内容：
  - 在 `pkg/progress/progress.go` 的 `StatsTicker.Init` 中，扫描统计初始化完成后立即输出一次当前进度快照，不再等待首个定时统计周期才打印 `stats-json`。
  - 抽取统一的当前进度输出方法，复用到初始化阶段和停止阶段，保持 JSON 与普通进度输出路径一致。
  - 为 RPS 和进度百分比计算增加零时长、零总请求数保护，避免初始化瞬间或总数为 `0` 时出现不稳定的计算结果。
- 修改目的或影响：
  - 让扫描详情页依赖的 `progress.total_requests` 能在扫描刚开始时就通过后端进度流被感知，而不是等到扫描结束或首个统计周期后才出现。
  - 对于执行很快的短任务，也能更稳定地保留初始化阶段的预估总请求数，减少详情页“预估总请求数为空/结束后才显示”的情况。

## 2026-06-22 20:20 改用内存计数统计实际请求数并移除 trace 日志依赖

- 变动目录：`internal/runner/`、`internal/tests/testutils/`、`pkg/progress/`、`pkg/protocols/http/`
- 变动文件：`internal/runner/runner.go`、`internal/tests/testutils/testutils.go`、`pkg/progress/progress.go`、`pkg/protocols/http/request.go`
- 具体修改内容：
  - 在 `pkg/progress/progress.go` 中为扫描进度新增内部 `actual_requests` 计数器，并扩展 `Progress` 接口与 `stats-json` 输出，使扫描进程可以直接维护真实发出的请求数。
  - 在 `pkg/protocols/http/request.go` 中将 HTTP 实际请求计数前移到真正调用 `Do`、`Dor`、`DoRaw`、`SendRawRequest` 的发送位置，只对真实出网的 HTTP 请求累加，自动排除项目缓存命中的情况。
  - 在 `internal/runner/runner.go` 中复用统一请求日志 hook，为非 HTTP 协议补充内部真实请求计数，同时继续保留 DAST 错误事件采集逻辑。
  - 在 `internal/tests/testutils/testutils.go` 中同步补齐新的进度接口桩实现，避免测试代码因接口扩展而失配。
- 修改目的或影响：
  - 扫描详情页和后端运行时不再依赖 `data/runtime/<task-id>/trace.log` 回扫统计真实请求数，显著减少大任务下的磁盘占用。
  - 对外接口继续只暴露 `requests` 作为真实请求数，HTTP 场景下统计口径与原先“`from_cache=false` 才计数”的需求保持一致。
