# Server API

本文档描述 `server` 目录当前对外提供的 HTTP 接口。所有接口统一使用 JSON 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {}
}
```

通用错误码：

- `0`：成功
- `40001`：请求参数错误
- `40101`：未登录或登录状态已失效
- `40301`：已登录但无权访问当前资源
- `40401`：资源不存在
- `50001`：服务器内部错误
- `50301`：服务暂不可用

服务默认监听地址为 `:8686`，接口统一挂载在 `/api/v1` 下。

除 `GET /api/v1/auth/challenge` 和 `POST /api/v1/auth/login` 外，所有接口都需要在请求头中携带登录后获取的访问令牌：

```http
Authorization: Bearer <access_token>
```

服务端启动前必须配置 `auth.jwt_secret` 或环境变量 `MANSCAN_JWT_SECRET`，密钥长度至少 32 个字符；可通过 `auth.token_ttl_minutes` 或 `MANSCAN_TOKEN_TTL_MINUTES` 调整访问令牌有效期，默认 480 分钟。第三方 API Key 配置还必须设置独立的 `auth.api_key_encryption_key` 或环境变量 `MANSCAN_API_KEY_ENCRYPTION_KEY`，密钥长度至少 32 个字符，建议使用高熵随机值并妥善备份；密钥变更后历史密文将无法解密。此配置是服务启动必需项，不复用 JWT 密钥。

统计口径说明：

- 主页“漏洞处理状态”（`vulnerability_status`）统计全部状态，包含 `fixed`（已修复）、`false_positive`（误报）、`ignored`（忽略）及 `risk_ignored`（有风险暂时忽略），总数也包含这些状态。
- 其他漏洞数量与资产风险统计继续排除 `fixed`、`false_positive`，状态比较不区分大小写；`ignored`、`risk_ignored` 仍参与统计。适用于资产风险分布、主机漏洞排行，以及域名/主机资产列表、详情、筛选与导出；主页待处理漏洞仍仅统计 `unreviewed`（未审核）。

- 扫描任务响应中的 `tech_count` 表示指纹命中数量，即命中结果中 `info.tags` 包含 `tech`、`detect` 或 `favicon` 任一标签的数量，不再根据模板名称或结果名称是否包含“指纹识别”判断。

## 主页仪表盘

主页数据按四个独立区块获取，前端可并行请求并独立展示加载状态，不必等待所有统计完成。所有接口均需要 `Authorization: Bearer <access_token>`，无请求参数。

### 获取漏洞及高危端口概览

- 请求方法和路径：`GET /api/v1/dashboard/overview`
- 请求参数：无；不支持时间范围、扫描任务或资产过滤，统计整个系统的现有数据。
- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "vulnerability_status": {
      "total": 103,
      "unreviewed": 40,
      "confirmed": 20,
      "ticketed": 10,
      "fixed": 12,
      "recurred": 3,
      "false_positive": 7,
      "ignored": 5,
      "risk_ignored": 6
    },
    "pending_vulnerabilities": {
      "total": 40,
      "critical": 5,
      "high": 10,
      "medium": 15,
      "low": 8
    },
    "processed_vulnerabilities": { "total": 44, "critical": 4, "high": 8, "medium": 18, "low": 12 },
    "fixed_vulnerabilities": { "total": 12, "critical": 1, "high": 3, "medium": 4, "low": 3 },
    "high_risk_open_ports": 12
  }
}
```

- 字段说明：所有数量均为整数；`vulnerability_status` 从 `manscan_vulnerabilities` 统计全部漏洞记录，不按处理状态排除，状态比较不区分大小写。`total` 包含已修复、误报、忽略和有风险暂时忽略；八个状态字段分别返回未审核、已确认、已发单、已修复、复发、误报、忽略和有风险暂时忽略的实际数量，无对应记录时返回 `0`。此全量口径仅用于漏洞处理状态，不改变资产风险、主机漏洞排行及资产漏洞数量的排除规则。
- 待处理口径：仅统计 `status=unreviewed` 的漏洞，`total` 与 `vulnerability_status.unreviewed` 相等，等级字段依次表示严重、高危、中危、低危。`info`、`unknown` 等等级计入 `total`，不计入这四个等级字段，因此四项之和可能小于 `total`。
- `processed_vulnerabilities` 统计已确认、已发单、复发、忽略及有风险暂时忽略（`confirmed,ticketed,recurred,ignored,risk_ignored`）。`fixed_vulnerabilities` 只统计已修复。两组与待处理分布使用相同字段、等级和总数规则，无数据时各项为 0。三组来自同一次分组查询。
- 高危开放端口口径：`manscan_asset_host_port` 中同时满足 `is_alive=1` 和 `is_high_risk_port=1` 的记录，按 `ip_address` 与 `port_number` 去重后计数；不同主机的相同端口数字分别计数。
- 错误码：`40101` / HTTP 401 表示未登录或令牌无效；`50301` / HTTP 503 表示查询失败或超时，`data=null`，可稍后重试。
- 使用示例：

```bash
curl -H 'Authorization: Bearer <access_token>' \
  'http://127.0.0.1:8686/api/v1/dashboard/overview'
```

### 获取侧边栏徽标数量

登录后使用 `GET /api/v1/dashboard/badges`，无请求参数。查询全系统运行中任务数和未审核漏洞数，均为非负整数，无数据时为 0。该接口不返回列表或进度。

```bash
curl -H 'Authorization: Bearer <access_token>' \
  'http://127.0.0.1:8686/api/v1/dashboard/badges'
```

```json
{"code":0,"message":"success","data":{"running_scans":2,"unreviewed_vulnerabilities":40}}
```

未登录或令牌失效返回 HTTP 401（`40101`）。统计查询失败或超时返回 HTTP 503（`50301`），`data` 为 `null`，可保留上次成功值后重试。

### 获取主机与域名资产风险数量

- 请求方法和路径：`GET /api/v1/dashboard/asset-risks`
- 请求参数：无。
- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "hosts": {"critical": 3, "high": 8, "medium": 12, "low": 5, "no_risk": 20, "unknown": 2},
    "domains": {"critical": 1, "high": 6, "medium": 10, "low": 4, "no_risk": 15, "unknown": 1}
  }
}
```

- 字段说明：`hosts` 表示 `manscan_asset_host` 中的资产数量，`domains` 表示 `manscan_asset_domain` 中的资产数量，均包含当前不存活的资产。每个资产只归入一个等级。
- 关联口径：主机按 `manscan_vulnerabilities.asset_host = manscan_asset_host.ip_address` 关联；域名按 `manscan_vulnerabilities.asset_endpoint = manscan_asset_domain.domain` 关联，保留资产端点中的端口，不做域名截断。未登记到对应资产表的漏洞不会增加资产数量。
- 风险口径：仅排除 `fixed`、`false_positive` 状态，`ignored`、`risk_ignored` 参与统计，以剩余漏洞的最高等级按 `critical > high > medium > low` 分类，与资产列表、详情和导出口径一致。
- 无风险口径：`no_risk` 表示不存在有效漏洞的资产（包括仅关联已修复、误报漏洞的资产）。额外返回 `unknown`：有有效漏洞但其等级全部为 `info`、`unknown` 或其他未识别值的资产，避免错误归为无风险。六项之和等于对应资产表的记录总数。
- 错误码：`40101` / HTTP 401 表示未登录或令牌无效；`50301` / HTTP 503 表示任一聚合查询失败或超时，`data=null`，不返回部分结果。
- 使用示例：

```bash
curl -H 'Authorization: Bearer <access_token>' \
  'http://127.0.0.1:8686/api/v1/dashboard/asset-risks'
```

### 获取主机漏洞数量与开放端口数量 Top10

- 请求方法和路径：`GET /api/v1/dashboard/host-rankings`
- 请求参数：无；排行榜固定最多返回 10 项，不支持修改条数或分页。
- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "top_vulnerabilities": [
      {"ip_address": "10.0.0.1", "vulnerability_count": 25},
      {"ip_address": "10.0.0.2", "vulnerability_count": 18}
    ],
    "top_ports": [
      {"ip_address": "10.0.0.2", "port_count": 20},
      {"ip_address": "10.0.0.1", "port_count": 12}
    ]
  }
}
```

- 字段说明：`top_vulnerabilities` 表示主机 IP 与漏洞数量，`top_ports` 表示主机 IP 与存活端口数字数量。只返回存在对应记录且登记在 `manscan_asset_host` 中的主机，不补零，不要求主机本身 `is_alive=1`。
- 漏洞数量口径：按 `asset_host` 关联 IP，仅排除 `fixed`、`false_positive` 后统计漏洞记录，包含 `ignored`、`risk_ignored`，与主机资产列表口径一致；不会将仅有域名端点、没有主机 IP 关联的漏洞猜测分配给主机。
- 端口数量口径：按 `ip_address` 关联 IP，仅统计 `is_alive=1` 的记录；同一主机的相同 `port_number` 只计 1 个，不区分协议和服务名，与主机资产列表的 `port_count` 口径一致。
- 排序：数量降序；数量相同按 IP 字符串升序。少于 10 项时返回实际条数，无数据返回 `[]`。
- 错误码：`40101` / HTTP 401 表示未登录或令牌无效；`50301` / HTTP 503 表示任一查询失败或超时，`data=null`。
- 使用示例：

```bash
curl -H 'Authorization: Bearer <access_token>' \
  'http://127.0.0.1:8686/api/v1/dashboard/host-rankings'
```

### 获取域名与主机服务指纹数量 Top10

- 请求方法和路径：`GET /api/v1/dashboard/service-fingerprints`
- 请求参数：无；两组排行榜各最多返回 10 项，不支持修改条数或分页。
- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "domains": [{"app_name": "nginx", "count": 30}],
    "hosts": [{"service_name": "ssh", "count": 50}]
  }
}
```

- 字段说明：`domains` 按 `manscan_asset_domain_service_assets.app_name` 分组计数；`hosts` 按 `manscan_asset_host_port.service_name` 分组计数，返回具体指纹名称和对应记录数量，不使用主机端口表的 `app_name` 替代 `service_name`。
- 统计口径：两组均仅统计 `is_alive=1` 的记录，排除名称为 NULL、空字符串或全为空格的记录，不按主机去重，也不按版本拆分。同一主机不同存活端口命中同一 `service_name` 时分别计数。沿用数据库的字符串排序规则，不额外拆分指纹字符串。
- 排序：数量降序；数量相同按指纹名称升序。少于 10 项时返回实际条数，无数据返回 `[]`。
- 错误码：`40101` / HTTP 401 表示未登录或令牌无效；`50301` / HTTP 503 表示任一查询失败或超时，`data=null`。
- 使用示例：

```bash
curl -H 'Authorization: Bearer <access_token>' \
  'http://127.0.0.1:8686/api/v1/dashboard/service-fingerprints'
```

### 性能与调用约束

- 每个区块只执行两条数据库聚合查询：概览合并状态与等级统计，资产风险分别聚合主机和域名，两组排行榜各自聚合。完整主页共八条查询，不加载漏洞明细、不按资产逐条查询，不做 N+1 查询。
- 分拆原因：资产风险需要按关联资产聚合有效漏洞，Top10 需要分组及排序，数据增长时可能比概览更慢；拆分后支持并行加载、独立失败重试，避免最慢区块阻塞整个主页。拆分本身不会减少数据库总工作量。
- 每个区块共享 5 秒数据库查询时限，并继承请求取消和更短的上游超时；超时或查询失败统一返回 HTTP 503。该时限不包含鉴权查询和网络传输，不能视为端到端延迟承诺。
- 直接查询当前数据库，不引入缓存延迟；各区块及各查询不是同一事务快照，扫描入库或修改状态期间可能出现短暂统计差异。建议前端定时刷新时避免高频轮询和重复发起同一区块的并行请求。
- 可使用 `go test ./server/internal/repository -run '^$' -bench '^BenchmarkDashboardQueries$' -benchtime=5x -count=1` 复现本地合成数据评估：1,000 个主机、1,000 个域名、100,000 条漏洞、100,000 条端口、10,000 条域名指纹。基准使用内存 SQLite 和部分现有索引，仅衡量聚合查询，不包含 MySQL 网络、鉴权和 HTTP 耗时；生产响应时间应在真实 MySQL 数据集上压测并结合 `EXPLAIN` 确认。
- 2026-10-14 在 Apple M2 / Go 1.26.3 上运行上述基准，各区块两条查询的平均累计耗时分别为：概览约 67.9 ms、资产风险约 83.0 ms、主机排行榜约 33.5 ms、服务指纹排行榜约 25.1 ms。这些不是生产接口响应时间或 P95；拆分可避免所有查询顺序串行完成后才返回第一块数据。
- 大数据部署可评估覆盖索引：漏洞表 `(status, severity)`、`(asset_host, status, severity)`、`(asset_endpoint, status, severity)`，端口表 `(is_alive, is_high_risk_port)`、`(is_alive, ip_address)`、`(is_alive, service_name)`，域名指纹表 `(is_alive, app_name)`。风险查询中的状态规范化函数可能限制状态索引条件下推；索引收益必须通过实际执行计划验证。本次不自动修改已有表结构或新增生产索引。

## 认证与鉴权

### 获取登录验证码挑战

- 请求方法和路径：`GET /api/v1/auth/challenge`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "challenge_id": "86d4f193-6fbf-4a74-a1f1-75f0c71d6a9b",
    "challenge_type": "orbital_slider",
    "expires_at": "2026-10-12T18:05:00+08:00",
    "scene": {
      "theme": "neo_orbit",
      "seed": 1219102391,
      "canvas_size": 320,
      "center_x": 160,
      "center_y": 160,
      "radius": 112,
      "start_angle": 28.2,
      "target_angle": 246.4,
      "decoy_angles": [293.4, 5.4, 89.4, 177.4]
    },
    "requirements": {
      "angle_tolerance": 6,
      "min_drag_duration_ms": 300,
      "max_drag_duration_ms": 10000,
      "min_track_points": 3,
      "max_track_points": 240
    }
  }
}
```

- 错误码说明：
  - `50001`：生成验证码失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/auth/challenge"
```

验证码挑战为一次性使用，默认 5 分钟过期。前端应按 `scene` 渲染轨道滑块交互，并在登录时提交最终角度、拖动耗时和轨迹点。

### 登录

- 请求方法和路径：`POST /api/v1/auth/login`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `username` | `string` | 是 | 登录用户名，最长 64 个字符 |
| `password` | `string` | 是 | 登录密码，最长 256 个字符 |
| `challenge_id` | `string` | 是 | `GET /api/v1/auth/challenge` 返回的验证码挑战 ID |
| `challenge_answer.angle` | `number` | 是 | 前端拖动结束后的角度，单位为度 |
| `challenge_answer.drag_duration_ms` | `int` | 是 | 用户完成拖动的耗时，单位毫秒 |
| `challenge_answer.track` | `array<object>` | 是 | 拖动轨迹点数组，每个点包含 `x`、`y`、`t` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "access_token": "eyJhbGciOiJIUzI1NiIs...",
    "token_type": "Bearer",
    "expires_at": "2026-10-10T18:00:00+08:00",
    "user": {
      "id": 1,
      "username": "admin",
      "role": "admin"
    }
  }
}
```

- 错误码说明：
  - `40001`：请求体格式错误、缺少用户名/密码/验证码参数，或验证码校验失败；验证码失败时响应 `data.refresh_required=true`
  - `40101`：用户名或密码错误；已存在的启用账户密码错误时，响应 `data.remaining_attempts` 表示剩余可尝试次数，`data.locked` 表示本次失败后是否已锁定
  - `40301`：用户已被禁用或账户已锁定
  - `50001`：登录过程发生内部错误

- 验证码失败响应示例：

```json
{
  "code": 40001,
  "message": "验证码校验失败，请刷新后重试",
  "data": {
    "refresh_required": true
  }
}
```

- 登录失败响应示例：

```json
{
  "code": 40101,
  "message": "用户名或密码错误，还可尝试 4 次",
  "data": {
    "remaining_attempts": 4,
    "locked": false
  }
}
```

- 锁定说明：
  - 同一账户连续密码错误达到 5 次后，服务端会将账户状态改为 `locked`。
  - 账户锁定后，即使输入正确密码也无法登录，响应 `40301`，并返回 `data.locked=true`、`data.remaining_attempts=0`。
  - 成功登录会清零该账户的连续登录失败次数。

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "username":"admin",
    "password":"YOUR_PASSWORD",
    "challenge_id":"86d4f193-6fbf-4a74-a1f1-75f0c71d6a9b",
    "challenge_answer":{
      "angle":246.4,
      "drag_duration_ms":820,
      "track":[
        {"x":160,"y":160,"t":0},
        {"x":190,"y":148,"t":320},
        {"x":220,"y":130,"t":820}
      ]
    }
  }'
```

### 获取当前用户

- 请求方法和路径：`GET /api/v1/auth/me`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "username": "admin",
    "role": "admin"
  }
}
```

- 错误码说明：
  - `40101`：未登录、访问令牌过期、已退出登录或用户被禁用
  - `50001`：获取当前用户失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/auth/me" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 用户角色与权限

登录、获取当前用户以及用户管理接口的 `role` 使用下表中的标识。只有管理员可以分配角色。角色变更后，服务端在下一次请求时读取用户的当前角色。

| 角色标识 | 显示名称 | 资产配置中心权限 |
| --- | --- | --- |
| `user` | 普通用户 | 仅查看 |
| `asset_maintainer` | 资产维护喵 | 可查看全部配置，仅可新增、编辑全局扫描白名单（`scanDisabled`），不能删除任何配置 |
| `admin` | 管理员 | 可查看、新增、编辑、删除全部分类的配置 |

资产维护喵在其他模块沿用普通用户权限，包括只读查看可忽略漏洞规则。客户端应保留并展示 `asset_maintainer`，避免编辑用户时将其重置为 `user`。资产配置表单应为该角色固定白名单大分类，仅对白名单行显示编辑入口，隐藏删除入口。

### 获取用户列表

- 请求方法和路径：`GET /api/v1/users`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `10` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 1,
    "totalPages": 1,
    "items": [
      {
        "username": "admin",
        "role": "admin",
        "status": "enabled",
        "last_login_at": "2026-10-10T18:00:00+08:00"
      }
    ]
  }
}
```

- 错误码说明：
  - `40001`：`page` 或 `page_size` 参数不合法
  - `40101`：未登录、访问令牌过期、已退出登录或用户被禁用
  - `40301`：当前用户不是管理员
  - `50001`：获取用户列表失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/users?page=1&page_size=10" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 新增用户

- 请求方法和路径：`POST /api/v1/users`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `username` | `string` | 是 | 登录用户名，最长 64 个字符，必须唯一 |
| `password` | `string` | 是 | 登录密码，长度必须大于 8 且最长 72 个字符，需同时包含字母、数字、标点或符号；服务端使用 bcrypt 哈希后入库 |
| `role` | `string` | 否 | 角色，可选值：`admin`、`asset_maintainer`、`user`，默认 `user` |
| `status` | `string` | 否 | 状态，可选值：`enabled`、`disabled`、`locked`，默认 `enabled` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "username": "operator",
    "role": "user",
    "status": "enabled",
    "last_login_at": null
  }
}
```

- 错误码说明：
  - `40001`：请求体格式错误、缺少 `username` 或 `password`、密码不满足复杂度要求、字段长度不合法、`username` 已存在，或 `role`/`status` 取值不合法
  - `40101`：未登录、访问令牌过期、已退出登录或用户被禁用
  - `40301`：当前用户不是管理员
  - `50001`：新增用户失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/users" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "username":"operator",
    "password":"YOUR_PASSWORD1!",
    "role":"user",
    "status":"enabled"
  }'
```

### 修改用户

- 请求方法和路径：`PUT /api/v1/users/{username}`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `username` | `string` | 是 | 路径参数，待修改的登录用户名 |
| `password` | `string` | 否 | 新登录密码；传入时必须长度大于 8 且最长 72 个字符，并同时包含字母、数字、标点或符号 |
| `role` | `string` | 否 | 新角色，可选值：`admin`、`asset_maintainer`、`user` |
| `status` | `string` | 否 | 新状态，可选值：`enabled`、`disabled`、`locked`；设置为 `enabled` 时会清零连续登录失败次数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "username": "operator",
    "role": "asset_maintainer",
    "status": "enabled",
    "last_login_at": null
  }
}
```

- 错误码说明：
  - `40001`：请求体格式错误、未提供任何可修改字段、密码不满足复杂度要求，或 `role`/`status` 取值不合法
  - `40101`：未登录、访问令牌过期、已退出登录或用户被禁用
  - `40301`：当前用户不是管理员
  - `40401`：用户不存在
  - `50001`：修改用户失败

- 使用示例：

```bash
curl -X PUT "http://127.0.0.1:8686/api/v1/users/operator" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role":"asset_maintainer"}'
```

### 删除用户

- 请求方法和路径：`DELETE /api/v1/users/{username}`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `username` | `string` | 是 | 路径参数，待删除的登录用户名 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "username": "operator",
    "deleted_count": 1
  }
}
```

- 错误码说明：
  - `40001`：`username` 路径参数不合法
  - `40101`：未登录、访问令牌过期、已退出登录或用户被禁用
  - `40301`：当前用户不是管理员
  - `40401`：用户不存在
  - `50001`：删除用户失败

- 使用示例：

```bash
curl -X DELETE "http://127.0.0.1:8686/api/v1/users/operator" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 退出登录

- 请求方法和路径：`POST /api/v1/auth/logout`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "revoked": true
  }
}
```

- 错误码说明：
  - `40101`：未登录或登录状态已失效
  - `50001`：退出登录失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/auth/logout" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 数据库表

鉴权体系需要先执行以下建表 SQL：

- `docs/SQL/create_manscan_users.sql`：用户表，存储用户名、bcrypt 密码哈希、角色、状态、连续登录失败次数和最后登录时间。
- `docs/SQL/create_manscan_user_sessions.sql`：用户会话表，存储 JWT `jti`、访问令牌 SHA-256 哈希、过期时间和吊销时间。
- `docs/SQL/create_manscan_auth_challenges.sql`：登录验证码挑战表，存储一次性轨道滑块验证码的答案、渲染种子、过期时间和使用时间。
- `docs/SQL/alter_manscan_users_add_login_lock.sql`：存量用户表升级脚本，为已有部署补充账户锁定状态和连续登录失败次数字段。
- `docs/SQL/alter_manscan_users_drop_display_name.sql`：存量用户表升级脚本，删除不再使用的展示名称字段。

访问令牌本身不会明文入库；退出登录会写入会话 `revoked_at`，后续请求即使 JWT 尚未过期也会被拒绝。

## 用户设置

### 获取当前用户主题设置

- 请求方法和路径：`GET /api/v1/settings/theme`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "theme": "cartoon",
    "dark_mode_enabled": false
  }
}
```

- 错误码说明：
  - `40101`：未登录或登录状态已失效
  - `50001`：获取主题设置失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/settings/theme" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

用户尚未保存过设置时，接口返回默认配置：`theme=cartoon`、`dark_mode_enabled=false`。

### 保存当前用户主题设置

- 请求方法和路径：`PUT /api/v1/settings/theme`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `theme` | `string` | 是 | 主题标识，1-32 位小写字母、数字、下划线或连字符，且以字母或数字开头；保存时会转为小写 |
| `dark_mode_enabled` | `bool` | 是 | 是否开启深色模式 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "theme": "cartoon",
    "dark_mode_enabled": false
  }
}
```

- 错误码说明：
  - `40001`：请求体格式错误或 `theme` 不合法
  - `40101`：未登录或登录状态已失效
  - `50001`：保存主题设置失败

- 使用示例：

```bash
curl -X PUT "http://127.0.0.1:8686/api/v1/settings/theme" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "theme": "cartoon",
    "dark_mode_enabled": false
  }'
```

### 数据库表

- `docs/SQL/create_manscan_user_settings.sql`：用户设置表，按当前登录用户保存主题标识和深色模式开关。

## 文章正文查询

`GET /api/v1/documents/content` 需要登录。接口从 `manscan_doc_documents` 读取 Markdown 正文。

| 查询参数 | 类型 | 必填 | 说明 |
|----------|------|------|------|
| `title` | `string` | 是 | 1–200 个字符，至少包含一个非空白字符。使用数据库标题字段的等值比较规则。 |

同一标题匹配多篇时，返回最近更新的一篇。更新时间相同时，按文章 ID 降序取第一篇。

成功响应中的 `data.content_md` 是原始 Markdown 字符串。文章正文为空时返回空字符串。

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "content_md": "# 使用说明\n\n这里是正文。"
  }
}
```

| HTTP 状态 | 错误码 | 说明 |
|-----------|--------|------|
| 400 | `40001` | 标题缺失或格式无效 |
| 401 | `40101` | 未登录或登录状态已失效 |
| 404 | `40401` | 没有匹配标题的文章 |
| 500 | `50001` | 查询或鉴权失败 |

```bash
curl --get "http://127.0.0.1:8686/api/v1/documents/content" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  --data-urlencode "title=使用说明"
```

## 1. 获取模板列表

- 请求方法和路径：`GET /api/v1/templates`

- 请求参数：

| 参数         | 类型                    | 必填 | 说明                          |
|------------|-----------------------|----|-----------------------------|
| `page`     | `int`                 | 否  | 页码，最小为 `1`，默认 `1`           |
| `name`     | `string` / `string[]` | 否  | 按模板名称或模板 ID 模糊过滤，支持逗号分隔和多参数 |
| `tag`      | `string` / `string[]` | 否  | 按标签过滤，支持逗号分隔和多参数            |
| `severity` | `string` / `string[]` | 否  | 按严重级别过滤                     |
| `protocol` | `string` / `string[]` | 否  | 按模板 YAML 顶层执行块识别出的协议类型过滤 |
| `iskev`    | `bool`                | 否  | 是否仅保留包含 `kev` 标签的模板         |
| `iscve`    | `bool`                | 否  | 是否仅保留包含 `cve` 标签的模板         |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 20,
    "total": 2,
    "totalPages": 1,
    "items": [
      {
        "id": "CVE-2025-0001",
        "name": "Example Template",
        "description": "template description",
        "severity": "high",
        "author": "team",
        "protocols": ["http"],
        "tags": ["cve", "kev"]
      }
    ]
  }
}
```

- 错误码说明：
  - `40001`：查询参数格式不正确，例如 `page` 非整数
  - `50001`：模板目录读取或解析失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/templates?page=1&tag=cve&severity=high"
```

## 2. 获取模板详情

- 请求方法和路径：`GET /api/v1/templates/:id`

- 请求参数：

| 参数   | 类型       | 必填 | 说明         |
|------|----------|----|------------|
| `id` | `string` | 是  | 模板 ID，路径参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": "CVE-2025-0001",
    "protocols": ["http"],
    "name": "Example Template",
    "tags": ["cve", "kev"],
    "severity": "high",
    "description": "template description",
    "impact": "",
    "remediation": "",
    "reference": ["https://example.com"],
    "cvssScore": 9.8,
    "vendor": "vendor",
    "product": "product",
    "shodanQuery": [],
    "fofaQuery": [],
    "content": "id: CVE-2025-0001\n..."
  }
}
```

- 错误码说明：
  - `40001`：模板 ID 为空
  - `40401`：模板不存在
  - `50001`：模板文件读取或解析失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/templates/CVE-2025-0001"
```

## 3. 获取模板标签选项

- 请求方法和路径：`GET /api/v1/templates/options/tags`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "items": ["cve", "kev", "tech"]
  }
}
```

- 错误码说明：
  - `50001`：模板目录读取或解析失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/templates/options/tags"
```

## 4. 获取模板协议选项

- 请求方法和路径：`GET /api/v1/templates/options/protocols`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "items": ["code", "dns", "file", "headless", "http", "javascript", "ssl", "tcp", "workflows"]
  }
}
```

- 说明：
  - 协议选项来自模板 YAML 顶层执行块识别，只读取顶层 key，不扫描全文字符串。
  - 当前执行块白名单包括 `http`、`tcp`、`dns`、`ssl`、`file`、`headless`、`javascript`、`code`、`workflows`、`websocket`、`whois`、`offlinehttp`，并兼容历史顶层 key：`requests` 归一为 `http`，`network` 归一为 `tcp`。

- 错误码说明：
  - `50001`：模板目录读取或解析失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/templates/options/protocols"
```

## 5. 获取模板统计

- 请求方法和路径：`GET /api/v1/templates/stats`

- 请求参数：无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "templateCount": 100,
    "kevTemplateCount": 8,
    "cveTemplateCount": 60,
    "fingerprintTemplateCount": 20
  }
}
```

- 说明：
  - `fingerprintTemplateCount` 表示 `info.tags` 中包含 `tech`、`detect` 或 `favicon` 任一标签的模板数量，同一个模板只统计一次。

- 错误码说明：
  - `50001`：模板目录读取或解析失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/templates/stats"
```

## 6. 获取扫描任务统计

- 请求方法和路径：`GET /api/v1/scans/stats`

- 请求参数：

无

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "total": 18,
    "running": 0,
    "saved_requests": 12345
  }
}
```

- 说明：
  - `total` 表示扫描任务总数。
  - `running` 表示当前状态为 `running` 的任务数。
  - `saved_requests` 仅统计最终状态为 `success` 的扫描任务，统计口径为 `SUM(pre_cluster_total_requests - real_requests)`，并且不会小于 `0`；历史任务没有 `pre_cluster_total_requests` 时回退使用 `total_requests`。
  - `failed`、`cancelled`、`paused` 以及仍在 `running` 的任务都不会计入该字段。

- 错误码说明：
  - `50001`：获取扫描任务统计失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/scans/stats"
```

## 7. 获取扫描任务名称选项

- 请求方法和路径：`GET /api/v1/scans/options/names`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `20` |
| `keyword` | `string` | 否 | 按扫描任务名称模糊搜索 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 20,
    "total": 2,
    "totalPages": 1,
    "items": [
      {
        "name": "demo-scan"
      }
    ]
  }
}
```

- 说明：
  - 该接口只返回去重后的任务名称，不返回任务详情。
  - 仅过滤空名称，名称以 `TRIM(name) <> ''` 为准。
  - 前端会在菜单打开时加载第一页，输入关键词后重新加载第一页，滚动到底部后继续请求下一页。

- 错误码说明：
  - `40001`：分页参数非法
  - `50001`：查询扫描任务名称失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/scans/options/names?page=1&page_size=20&keyword=demo"
```

## 8. 获取扫描任务列表

- 请求方法和路径：`GET /api/v1/scans`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `10` |
| `keyword` | `string` | 否 | 按任务名称、任务编号、创建人、描述模糊搜索 |
| `status` | `string` / `string[]` | 否 | 按任务状态过滤，支持逗号分隔和多参数 |
| `scan_strategy` | `string` / `string[]` | 否 | 按扫描策略过滤，支持逗号分隔和多参数 |
| `created_by` | `string` | 否 | 按创建人精确过滤 |
| `has_high_risk` | `bool` | 否 | 传 `true` 时只返回 `critical_count > 0 OR high_count > 0` 的任务；运行中任务会结合运行时快照判断 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 2,
    "totalPages": 1,
    "items": [
      {
        "id": 1,
        "task_no": "d4l8h4crvimc0n1abcde",
        "name": "demo-scan",
        "description": "",
        "status": "running",
        "created_by": "anonymous",
        "scan_strategy": "auto",
        "started_at": "2026-06-09T21:00:00+08:00",
        "finished_at": null,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 2,
        "low_count": 0,
        "info_count": 3,
        "tech_count": 4,
        "plugin_count": 50,
        "target_count": 1,
        "total_requests": 100,
        "pre_cluster_total_requests": 120,
        "real_requests": 10,
        "progress_percent": 10,
        "duration_seconds": 120,
        "last_message": "扫描进度更新"
      }
    ]
  }
}
```

- 说明：
  - 该接口以扫描任务表为主数据源，`manscan_task_results` 仅用于补充已完成任务的结果统计。
  - `total_requests` 是模板聚类后的进度总量；`pre_cluster_total_requests` 是相同执行范围在模板聚类前的预估总量，用于解释请求节省数量。
  - 运行中任务会叠加当前运行时快照，因此也会出现在列表中。

- 错误码说明：
  - `40001`：分页或过滤参数非法
  - `50001`：查询任务列表失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/scans?page=1&page_size=10&keyword=demo&status=running&has_high_risk=true"
```

## 9. 创建扫描任务

- 请求方法和路径：`POST /api/v1/scans`

- 请求参数：

请求体为 JSON，常用字段如下，未列出的字段会按当前实现原样透传到扫描参数构造逻辑：

| 字段                    | 类型         | 必填 | 说明                 |
|-----------------------|------------|----|--------------------|
| `name`                | `string`   | 否  | 任务名称，默认自动生成        |
| `description`         | `string`   | 否  | 任务描述               |
| `created_by`          | `string`   | 否  | 创建人，默认 `anonymous` |
| `targets`             | `string[]` | 否  | 目标列表，支持 IPv4/IPv6 CIDR 及 IPv4 末段范围（如 `192.0.2.161-190`），扫描前展开为所有 IP |
| `inline_targets_list` | `string`   | 否  | 多行目标文本，每行一个目标，同样支持 CIDR 网段及 IPv4 末段范围 |
| `exclude_targets`     | `string[]` | 否  | 排除目标               |
| `block_resolved_ips` | `bool` | 否 | 禁止域名解析的 IP，默认 `false`。关闭时，域名解析得到的 IP 不参与任务 IP/CIDR/ASN 禁扫匹配；开启时拦截命中禁扫的解析 IP。直接输入的 IP、域名禁扫规则及独立内网访问限制不受关闭操作影响。 |
| `tags`                | `string[]` | 否  | 模板标签过滤             |
| `include_ids`         | `string[]` | 否  | 模板 ID 过滤           |
| `severities`          | `string[]` | 否  | 严重级别过滤             |
| `protocols`           | `string[]` | 否  | 协议类型过滤，口径与模板协议选项一致 |
| `automatic_scan`      | `bool`     | 否  | 自动模版映射，默认关闭，对应 `-as` |
| `notify_on_start`     | `bool`     | 否  | 是否发送扫描任务发起通知，默认 `false`；仅为 `true` 时入队发送通知 |
| `preflight_fingerprint` | `bool`   | 否  | 是否前置指纹探测，默认 `true`；设置为 `false` 仅跳过扫描前主动指纹模板阶段，保留存活探测、Wappalyzer 被动识别和自动模版映射 |
| `screenshot_capture` | `bool` | 否 | 是否在扫描前 HTTP 存活探测后独立采集页面截图，默认 `false` |
| `filter_pandora` | `bool` | 否 | 过滤 Pandora 地址，默认 `false`；HTTP 存活探测的响应正文去除首尾空白后严格等于 `404 page not found` 时跳过该目标，不入库、不执行后续扫描 |
| `dast`                | `bool`     | 否  | 启用 DAST/fuzzable 模板，对应 `-dast` |
| `enable_code_templates` | `bool`   | 否  | 启用 Code 协议模板，对应 `-code` |
| `enable_file_templates` | `bool`   | 否  | 启用 File 协议模板，对应 `-file` |
| `interactsh_server`   | `string`   | 否  | 当前任务使用的 Interactsh 服务根地址，可填写主机名或 `http://`/`https://` 根地址，对应 `-interactsh-server` |
| `interactsh_token`    | `string`   | 否  | 当前任务使用的 Interactsh 鉴权 Token，最长 255 个字符，对应 `-interactsh-token`；会随扫描配置获取接口原样返回 |
| `no_interactsh`       | `bool`     | 否  | 禁用当前任务的 Interactsh/OOB 请求，对应 `-no-interactsh`，不能与上述两个字段同时配置 |
| `rate_limit`          | `int`      | 否  | 每速率窗口请求数，未设置或不大于 0 时默认 500；窗口默认 1 秒 |
| `template_threads`    | `int`      | 否  | 模板并发数              |
| `timeout`             | `int`      | 否  | 超时基础值，单位秒；未设置或不大于 0 时默认 5。用于前置 HTTP 探测超时，并作为主扫描及主动指纹扫描的 `--timeout`（连接超时及其他协议超时的派生基础）；显式正值保持不变，历史任务已保存的值不自动修改 |
| `project`             | `bool`     | 否  | 启用 Project 请求缓存，对应 `--project` |
| `project_path`        | `string`   | 否  | Project 缓存目录，对应 `--project-path`，为空时使用默认 `data/project` |
| `headless`            | `bool`     | 否  | 是否启用 headless，对应 `--headless` |
| `proxy`               | `string[]` | 否  | 代理列表               |

`block_resolved_ips` 对创建任务、HTTP 预检、主动指纹和主扫描生效；例如禁扫 `192.0.2.10` 且 `app.example.test` 解析到该地址时，默认仍扫描域名，开启后过滤该解析地址。存在其他未禁扫地址时继续尝试；全部地址被禁扫时拒绝扫描。输入目标本身为 `192.0.2.10` 时，两种状态都禁止。

该字段保存到任务配置，`GET /api/v1/scans/:id/config` 的 `data.config.block_resolved_ips` 返回保存值；重新扫描及暂停恢复保留它。旧任务升级后默认为 `false`，不继承此前隐含的解析 IP 禁扫行为。服务启动时仅新增该列，默认值为 `false`。字段不是布尔值时沿用 `40001` 参数错误；没有新增错误码。示例：`{"name":"示例扫描","targets":["app.example.test"],"exclude_targets":["192.0.2.10"],"block_resolved_ips":false}`。

此开关不允许直接扫描禁扫 IP，也不改变端口发现阶段对 IP 目标的禁扫。它不会使不支持的协议、不可达服务或 DNS 故障自动恢复。

至少需要提供 `targets` 或 `inline_targets_list` 之一。未开启端口扫描时沿用原目标数量规则；`port_scan.enabled=true` 时为限制网段展开和结果内存，单任务输入展开预算及去重后的 IP 数均不得超过 65536。

### 端口扫描配置 `port_scan`

创建任务页面的独立配置步骤、字段联动与验收要求见 [前端端口扫描需求](FRONTEND_PORT_SCAN_REQUIREMENTS.md)。本次目标替换、UDP 接入与入库规则见 [端口扫描执行链说明](PORT_SCAN_PIPELINE.md)。

创建任务 `POST /api/v1/scans` 新增可选对象 `port_scan`；省略或 `null` 表示关闭。`GET /api/v1/scans/:id/config` 在 `data.config.port_scan` 返回规范化配置；旧任务没有配置时省略该字段。`POST /api/v1/scans/:id/rescan` 和暂停恢复保留该配置，任务删除时清理关联配置。响应外层结构和原错误码不变。

| 字段 | 类型 | 必填 | 默认值与说明 |
| --- | --- | --- | --- |
| `enabled` | bool | 否 | `false`；仅为 `true` 时执行端口扫描 |
| `port_mode` | string | 否 | `top100`；单选 `top100`、`top1000`、`full`、`custom` |
| `ports` | string | 条件必填 | `custom` 时必填，如 `80,443,8000-8100`；其他模式不可填写；端口 1～65535，不接受文件路径或协议前缀 |
| `scan_mode` | string | 否 | `connect`；单选 `connect`（TCP Connect）、`syn`（TCP SYN）、`udp` |
| `rate` | int | 否 | 随时序模板；范围 1～100000，独立于主扫描速率；主动模式控制端口探测速率，被动模式传给 naabu 的 InternetDB 查询限流器 |
| `concurrency` | int | 否 | 随时序模板；范围 1～1000，对应 naabu 内部 worker `Threads/-c`，不是实际在途 TCP 连接数的严格上限；被动 HTTP 查询的并发容量由 naabu 按 `rate` 和系统资源决定，不由此字段单独控制 |
| `syn_workers` | int | 否 | 1，范围 1～256，仅 SYN 模式允许大于 1 |
| `timeout_ms` | int | 否 | 随时序模板；100～60000 毫秒；控制主动端口探测，不覆盖 naabu 被动 HTTP 客户端默认的 30 秒超时配置 |
| `retries` | int | 否 | 随时序模板；1～10，按 SDK 主动探测轮数语义，1 表示只执行一轮；不控制被动 HTTP 重试 |
| `warm_up_seconds` | int | 否 | 随时序模板；1～30 秒；不参与被动查询 |
| `max_runtime_seconds` | int | 否 | 0，范围 0～86400；0 为不限；主动端口发送阶段跨禁扫分组共享预算，不含主机发现，达到预算仍处理已有结果 |
| `host_discovery` | bool | 否 | `false`；扫描前独立主机发现阶段，需要原始报文权限和可用路由；仅有响应的 IP 进入端口扫描，全部无响应时跳过该组 |
| `discovery_methods` | string[] | 否 | 开启发现且省略时默认 `icmp_echo,icmp_timestamp,tcp_syn,tcp_ack`；还支持 `arp,ipv6_nd`；显式列表替代默认组合 |
| `discovery_syn_ports` | string | 否 | 选择 `tcp_syn` 时默认 `80,443`，使用数字列表/范围 |
| `discovery_ack_ports` | string | 否 | 选择 `tcp_ack` 时默认 `80,443`，使用数字列表/范围 |
| `verify` | bool | 否 | `false`；TCP 结果复验，UDP 和被动模式不可启用 |
| `passive` | bool | 否 | `false`；通过 naabu SDK 的被动流式模式查询固定 Shodan InternetDB 数据源，公网目标 IP 会发送给 Shodan；单个 IP 查询失败跳过并继续其他 IP；仅允许 connect 配置，不能同时启用主机发现、复验、智能扫描或非零最大发送时长 |
| `timing_template` | int | 否 | 3，允许 0～5；省略/null 与显式 0 不同；显式速度和超时字段优先于模板 |
| `smart_scan` | bool | 否 | `false`；使用 SDK 端口关联模型重排已选端口；不扩大所选端口范围；UDP/被动模式不可启用 |
| `prediction_threshold` | int | 否 | 20，0～100，智能扫描的最低关联置信度百分比 |
| `no_port_priority` | bool | 否 | `false`；关闭普通扫描的 top 端口分层优先顺序；启用智能扫描时仍由智能队列决定顺序 |

时序默认值（速率、内部并发、超时毫秒、探测轮数、阶段等待秒）：T0=`10,5,5000,1,5`；T1=`100,10,4000,1,4`；T2=`400,15,3000,2,3`；T3=`1000,25,1000,3,2`；T4=`10000,50,700,2,1`；T5=`30000,100,500,1,1`。数值字段传入 `null` 按省略处理。

请求示例：

```json
{
  "name": "IP 端口发现与漏洞扫描",
  "targets": ["192.0.2.0/30", "example.test"],
  "exclude_targets": ["192.0.2.2", "192.0.2.1:22"],
  "port_scan": {
    "enabled": true,
    "port_mode": "custom",
    "ports": "80,443,8080,8443",
    "scan_mode": "connect",
    "timing_template": 3,
    "rate": 300,
    "concurrency": 25,
    "syn_workers": 1,
    "timeout_ms": 1000,
    "retries": 3,
    "warm_up_seconds": 2,
    "max_runtime_seconds": 600,
    "host_discovery": false,
    "verify": true,
    "passive": false,
    "smart_scan": false,
    "no_port_priority": false
  }
}
```

创建响应仍为 HTTP 202、统一 `{code,message,data}` 封装，`data` 包含 `task`、`log_api`、`stream`、`task_api`。配置错误（非法端口、数值越界、互斥选项、开启扫描同时使用 `offline_http`、网段过大）返回原 `40001` 参数错误；端口阶段运行中权限不足、SDK 错误或恢复缓存写入失败使任务进入 `failed`，通过现有日志接口返回原因，不新增业务错误码。配置获取、重新扫描和删除不存在的任务仍使用原不存在错误码。

执行语义：

- 只选择原输入中的裸 IP、CIDR 和 IPv4 末段范围展开的 IP；域名、URL、显式 `IP:端口` 不参与端口发现，保留原扫描流程。未指定独立 `-host` 字段。
- 禁扫地址来自任务 `exclude_targets`，发包前过滤 IP 和每个端口，主机发现的 TCP 探测端口也受约束；全部排除则不扫描。IPv6 组播发现无法保证不触达禁扫目标，因此有禁扫规则时不能使用 `ipv6_nd`。
- 开启端口扫描后，原输入中的裸 IP（含网段展开的 IP）不再作为主扫描目标；仅保留发现的端点，域名、URL 和原本显式指定的端口目标保持原有流程。TCP 使用 `IP:port`，UDP 内部使用 `udp://IP:port`（IPv6 加方括号）保留协议；两者都进入后续指纹和漏洞扫描。未发现端口的 IP 不回退扫描；全部目标为空时正常跳过主扫描。
- 端口发现阶段不直接写入 `manscan_asset_host` 或 `manscan_asset_host_port`，主动发现和 Shodan 历史候选均只生成后续扫描目标、运行日志及恢复缓存。主机和端口资产完全依靠后续现有探测、指纹及主扫描结果处理链路写入；仅发现端口不保证最终生成资产记录。
- UDP 目标跳过 HTTP 存活探测、Wappalyzer 和普通 TCP 模板；使用带 udp 标签且不同时带 tcp 标签的 JavaScript 模板，保持显式发现端口，不自动改成模板默认端口。混合协议模板和不支持 UDP 的模板不对这些目标执行。后续结果取决于本次选中或自动映射的适用模板。UDP 指纹完成不对同地址端口执行跨协议资产失活清理。
- 主任务 `target_count` 保持原输入展开去重数量，不把发现端点混入该数值；发现的 TCP / UDP 端点数量在端口完成事件中展示。
- 端口扫描日志事件：`port_scan_started`、`port_scan_host_discovery_started`、`port_scan_host_discovery_completed`、`port_scan_result`、`port_scan_verified`、`port_scan_verification_failed`、`port_scan_partial`、`port_scan_completed`、`port_scan_skipped`、`port_scan_cache_reused`、`port_scan_cache_invalidated`、`port_scan_passive`，沿用日志分页和 SSE。端口探测请求计入任务累计请求数，整体预估的公开时机见任务详情进度说明。
- 日志展示文案：开始时为 `端口扫描开始：x 个 IP，模式 connect，端口选择 custom`（数量、模式和端口选择按任务实际配置）；发现端口时为 `发现 192.0.2.1:22/tcp（主动）` 或 `发现 192.0.2.1:22/tcp（被动）`，括号标记主动探测或 Shodan 历史记录来源；阶段结束时为 `端口扫描阶段结束：共发现 x 个 TCP 端口，y 个 UDP 端口`，数量按 IP、端口和协议去重统计。
- 主动 TCP Connect、SYN 和 UDP 在收到开放端口结果后立即输出 `port_scan_result`，被动查询在收到候选后立即输出；不等待当前分组或整个端口阶段结束，不受请求统计的 10 秒更新间隔限制。同一 IP、端口、协议的重复响应、重试及最终结果回放不重复输出发现日志。
- 开启 `verify` 时，首次发现立即输出 `发现 192.0.2.1:22/tcp（主动，待复验）`，仅用于日志展示；复验通过后输出 `port_scan_verified`（`端口复验通过：192.0.2.1:22/tcp`），通过后才加入后续扫描目标与完成计数。阶段成功结束时仍未通过的候选输出 `port_scan_verification_failed`（`端口未通过复验：192.0.2.1:22/tcp，未加入后续扫描`）；取消或异常退出不把尚未完成复验的候选标记为失败。两个复验事件均为 info 级别，复用原日志字段，不新增接口或错误码。主指纹与漏洞扫描仍等待端口阶段完成后开始。
- 启用主机发现时，SDK 子进程在实际开始发现时实时输出 `port_scan_host_discovery_started`：`主机发现开始：共 x 个 IP`；所有分组成功完成发现后、端口探测前输出 `port_scan_host_discovery_completed`：`主机发现完成：本次发现 x 个主机，无响应排除 y 个`。通过已有任务日志分页及 SSE 展示，事件字段结构不变；新增事件属于 info 级别，不新增接口或错误码。
- 主机发现严格要求原始报文环境：套接字或抓包初始化失败时立即结束为 `failed`，不再静默降级成 TCP Connect 端口扫描；保留初始化错误原因，通过现有任务详情/日志的失败摘要查看，接口路径、字段结构及业务错误码不变。一次新执行中，6 个未被排除的 IP 仅启用 `icmp_echo`，发现阶段预估为 6 次逻辑探测，不乘以端口数或端口扫描重试轮次；初始化失败尚未开始探测时实际请求增量为 0。累计数仍可能包含暂停恢复前已经发生的请求。
- 主机发现数量按实际参与发现的去重 IP 汇总，禁扫 IP、所选端口全部被禁扫的 IP、域名和 URL 不计入无响应数量。无响应排除数等于参与发现数减去有响应数；每组均只保留有响应 IP，整组无响应时也不再回退扫描。未启用、无可发现目标或复用完成缓存时不生成本次发现开始/完成事件；失败或取消不输出成功完成事件，不把未完成探测的 IP 算作无响应。
- 工作进程的初始化错误、协议解析错误及结果/进度回调错误按任务失败处理，任务状态为 `failed`，具体原因保留在进度 `last_message` 和 `task_failed` 日志中；后端为回收异常子进程执行的内部取消不代表任务取消，不会改写为“扫描任务已取消”。任务层仅在收到明确的任务取消请求时按 `cancelled` 处理，主动暂停仍按 `paused` 处理；未请求取消/暂停却收到 `context.Canceled` 的异常也按 `failed` 处理，保留原始错误。接口路径、字段结构和业务错误码不变。
- 任务失败同时通过后端日志输出 error 级别的 `scan task execution failed`，包含 `task_id` 和 `failure_reason`；后端默认使用标准错误流（stderr），部署时需同时收集 stderr，不能只收集 stdout。naabu 工作进程的原始 stderr 不直接透传，结构化错误由父进程接收后按上述任务失败日志输出。
- 暂停/取消会停止 SDK 工作进程；未完成阶段恢复后重新扫描并对端点去重，完成阶段复用包含 TCP / UDP 协议的 v2 任务级缓存。旧 v1 缓存会重新执行端口发现，并重置与旧目标序号关联的主扫描断点。达到发送预算的阶段记录可能不完整，不把未发现端口标为关闭。
- 被动查询使用 naabu v2.8.0 SDK，显式开启 `Passive` 和 `Stream`，不再使用 ManScan 自建 HTTP 查询循环。查询前继续排除私网、回环、链路本地及禁扫 IP；所有可查询 IP 在同一次 SDK 执行中共享查询限流器，不按禁扫端口拆批。端点禁扫规则用于过滤返回结果，不会触达目标端口；结果仍按所选端口范围和禁扫规则过滤、去重，并标记为被动历史候选。
- 被动查询的 `rate` 传给 naabu 查询限流器；实际 HTTP 并发容量主要由 `rate` 决定，部分路径还受系统文件描述符上限约束，`concurrency` 不再独立限制查询并发。HTTP 客户端使用 SDK 默认 30 秒超时配置，对可恢复网络错误最多重试 5 次并指数退避，实际尝试次数受超时限制；`timeout_ms`、`retries`、`warm_up_seconds` 不覆盖这些 HTTP 策略，内部 HTTP 重试不会重新获取 naabu 外层限流令牌。前端若仍展示固定并发和超时值，不应将其解释为被动 HTTP 查询的实际限制。
- 被动单 IP 的请求失败、非 200 状态或响应解码失败由 SDK 跳过，其他 IP 继续查询；404 表示无记录，当前 SDK 默认策略不会仅因 429 或 5xx 状态码进行退避重试。全部查询失败时也可能正常结束且无候选，完成状态不保证查询结果完整；恢复时已完成阶段仍复用缓存，需要重新扫描才能重新查询。SDK 初始化/执行错误、结果回调或持久化失败仍按任务失败处理。任务暂停/取消通过终止 SDK 工作进程及时停止在途请求，后续指纹和漏洞扫描仍主动执行。

配置独立存放于 `manscan_scan_task_port_scan`（`task_id` 主键关联主任务，`enabled`、`config_json`），随主任务事务创建/删除。服务启动自动创建/迁移新表；可预先执行 `server/migrations/create_scan_task_port_scan.sql`。SDK 版本、权限、恢复和依赖说明见 [PORT_SCAN.md](PORT_SCAN.md)。

CIDR 网段在任务创建时先展开为全部 IP，再与其他目标合并去重；IPv4 包含网络地址和广播地址。例如 `192.0.2.0/30` 展开为 `192.0.2.0`、`192.0.2.1`、`192.0.2.2`、`192.0.2.3`，重复提交单 IP 或重叠网段不会重复扫描同一 IP。仅裸 CIDR 按网段处理，`https://example.test/24` 等 URL 仍作为 URL。展开后的 IP 分别进行禁扫过滤、前置 HTTP 存活探测、指纹识别、可选截图及主扫描，各阶段仍受对应功能开关约束；不会因此自动枚举全部端口。

IPv4 末段范围支持 `192.0.2.161-190`，按升序展开为 `.161` 到 `.190`，包含两端，共 30 个 IP；也支持单地址范围 `192.0.2.161-161` 及末段 0、255。结束末段必须不小于起始末段且不大于 255，数字范围中的非法起始 IP、倒序或越界会返回 `40001`。仅支持裸 IPv4 末段范围，不展开带协议、端口的范围或完整起止 IP 写法。范围可与 CIDR、单 IP 混合输入并统一去重，后续各阶段使用展开后的 IP。

持久化和配置接口返回的 `targets` 为展开去重后的列表，`inline_targets_list` 保留原始文本；`target_count` 在创建响应、运行时、任务列表、详情和保存的结果统计中均按展开去重后的目标数计算，尚未扣除禁扫目标。重新扫描和暂停恢复也使用同一展开逻辑，兼容历史配置中的 CIDR 和 IPv4 末段范围；历史已完成任务的统计不自动重算。

`preflight_fingerprint` 省略或传入 `null` 时按开启处理，显式传入 `false` 时关闭。关闭后，不再启动扫描前 HTTP/非 HTTP 主动指纹子进程；前置阶段仍进行存活探测和 Wappalyzer 被动指纹识别（仍受 `offline_http`、`disable_http_probe` 原有开关约束），并保留指纹缓存供后续复用。非自动映射任务不再为主扫描追加 `tech,detect,favicon` 指纹标签排除，用户通过模板 ID、标签、严重级别或协议条件选中的指纹模板会在主扫描中正常执行；开启前置指纹时仍排除这些模板，避免重复执行。`automatic_scan=true` 时自动映射流程及其 detection templates 保持原有行为，不受该参数影响。任务暂停恢复、重新扫描和配置获取接口均保留此参数。

`screenshot_capture=true` 时，服务端在存活探测与原有前置主动指纹阶段完成后，仅对 HTTP 存活目标启动独立的浏览器内存截图阶段；通常随后继续原有主扫描。如果同时满足 `automatic_scan=false` 且没有其他模板选择条件，任务会在截图后跳过主扫描，并将 `plugin_count` 按 `screenshot` 计为 1；是否开启 `preflight_fingerprint` 只决定截图前是否执行主动指纹探测，不影响主扫描跳过判断。截图阶段不继承主扫描的自动映射、模板 ID、标签、严重级别和协议筛选。截图失败会记录 warning 并继续原有扫描，取消或暂停任务会取消正在进行的截图并关闭本任务浏览器上下文。该字段不能与 `offline_http=true` 或 `disable_http_probe=true` 同时使用。为兼容历史调用方，`include_ids` 中的 `screenshot` 会迁移为 `screenshot_capture=true` 并从持久化模板 ID 中移除。

`filter_pandora=true` 时，在扫描前 HTTP 存活探测取得响应后、全局被动匹配器和 Wappalyzer 执行之前，按响应正文进行过滤；不额外要求 HTTP 状态码为 404，也不匹配仅包含该短语的 HTML 或其他正文。跟随重定向时判断最终响应正文，重定向策略仍由原参数控制。命中目标不写入或更新域名、主机、端口及组件资产，也不将已有资产标记失活；跳过全局被动匹配、被动/主动指纹、截图、自动模板映射和主扫描。已有资产不会被删除。未命中目标、HTTP 无响应目标及 UDP 目标保持原有处理逻辑；端口发现后生成的 TCP 端点也执行此过滤。

过滤结果写入任务断点缓存，暂停恢复会继续跳过；开关配置不同的旧缓存重新探测。每个被过滤的输入目标产生 `target_pandora_filtered` 日志事件，说明跳过原因；所有目标均被过滤时，任务正常结束，`plugin_count=0`，并产生 `main_scan_skipped` 事件。`target_count` 仍表示原始展开去重后的输入数，过滤目标不计入存活/失活主机数，已经发生的 HTTP 探测请求仍计入请求统计。

该字段不能与 `offline_http=true` 或 `disable_http_probe=true` 同时使用，冲突返回原有参数错误码 `40001`。任务创建、配置获取、重新扫描及暂停恢复均保留该字段；省略、`null` 和历史任务按关闭处理。开启时若所需探测服务或网络配置不可用，任务失败并记录原因，避免静默绕过过滤。已有数据库缺少该字段时，部署前执行一次 [20261214_add_filter_pandora.sql](migrations/20261214_add_filter_pandora.sql)。新建数据库使用更新后的 `docs/SQL/create_manscan_scan_tasks.sql`，已包含该字段，不再执行此迁移脚本。

前端接入说明：独立前端仓库的 `src/pages/ScanTaskCreatePage.vue` 在扫描选项中增加“过滤 Pandora 地址”布尔开关，默认关闭，将 `filter_pandora` 放入表单初始值、对应步骤字段及提交载荷；与离线 HTTP、禁用 HTTP 探测互斥。`src/utils/scanTaskRecreateDraft.js` 的配置字段和布尔字段白名单也需加入该字段，确保“重新创建扫描”回填保留原设置。日志展示可将 `target_pandora_filtered` 标为“Pandora 地址已过滤”。本仓库只实现后端，未修改独立前端仓库。

已有数据库部署需先执行 `docs/SQL/alter_manscan_scan_tasks_preflight_fingerprint.sql`，历史任务默认开启；新建数据库使用更新后的建表脚本。

已有数据库部署需执行 `docs/SQL/alter_manscan_scan_tasks_add_notify_on_start.sql`，历史任务默认关闭发起通知；新建数据库使用更新后的建表脚本。

独立截图功能部署还需执行 `docs/SQL/alter_manscan_scan_tasks_add_preflight_screenshot.sql`；历史任务默认不截图。

截图采集完成后，图片以标准 Base64 写入 MySQL 表 `manscan_asset_domain_screenshots`，保存域名端点、最近采集完成时间（微秒精度）、图片 MIME 类型和原始大小。同一归一化 `domain` 的 Base64 与任一历史图片完全相同时，保留原记录 `id`，只更新 `captured_at`；内容不同才新增记录，不同域名或端口之间不合并。先后采集 A、B、A 时，第三次更新 A 的时间，历史条数仍为 2。并发或乱序写入时保留较新的采集时间，相同内容再次采集仍计为截图成功。

服务启动时自动创建/迁移此表，新增内部可空字段 `dedup_key CHAR(64)` 及唯一索引 `uk_screenshot_dedup`；新记录按域名和 Base64 的 SHA-256 摘要生成去重键，通过原子 upsert 避免并发重复写入。旧记录的去重键保持 NULL，按域名和大小写敏感的 Base64 精确比较后更新时间；如旧数据已有相同内容的重复行，固定更新 ID 最小的一条，不额外插入，也不自动删除其他历史数据。迁移同时删除旧截图表的 `file_name` 和域名资产表的 `screenshot_path` 列，保留图片 Base64 和其他资产字段。数据库账号需有建表/迁移权限（或由管理员预先建好匹配的表）；如保存接近 20 MiB 的图片，Base64 约为 26.7 MiB，MySQL `max_allowed_packet` 应覆盖编码后的单条记录，建议至少 64 MiB。

截图阶段直接通过浏览器截图接口获得 PNG 字节，在内存中编码并入库，不再调用落盘截图模板，也不生成图片文件、截图目标文件或截图专用错误日志。入库失败记录 warning 并继续扫描，不回退本地保存；只有成功入库才计入截图成功数量。浏览器按 `headless_bulk_size` 控制并发，继续支持 `page_timeout`、自定义请求头、代理、已安装 Chrome、浏览器启动参数和 CDP 端点。浏览器自身可能使用临时配置和缓存，这不包含截图图片。已有磁盘图片不会自动导入或删除。

截图前监听页面文档、JS、CSS、图片、字体、XHR 和 Fetch 的网络失败及 HTTP 4xx/5xx 响应（包含浏览器底层响应状态）；未出现 HTTP 错误的主动取消请求（包括 `net::ERR_ABORTED`）不计失败，favicon 等 `Other` 类型请求不触发重试。截图后逐像素检测白屏：透明像素按白色背景合成，全部像素的 RGB 分量均不低于 250 时判为空白；含可见深色内容的页面不会仅因白色占比高而被判为空白。资源加载失败、白屏或单次采集超时会在首次尝试后最多重试 3 次（共最多 4 次），每次使用新的独立浏览器上下文重新加载，每次分别受 `page_timeout` 限制。重试耗尽后不入库，计入截图失败并记录最终原因；不影响后续主扫描。取消或暂停任务会终止当前采集且不再重试，历史白屏记录不会自动删除。

截图查询响应删除 `file_name`，增加 `id` 作为稳定的截图标识；域名资产列表、详情和 XLSX 导出删除 `screenshot_path`。前端截图组件已使用 `id` 作为列表 key/失败标识，并使用 `captured_at` 按浏览器本地时区展示完整采集时间（到秒）。最新截图、历史卡片及放大预览均不再展示文件名，同日多张截图使用各自的 ID，不会因日期相同而冲突。


- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task": {
      "id": 1,
      "task_no": "d4l8h4crvimc0n1abcde",
      "name": "scan-20260609-210000",
      "description": "",
      "status": "pending",
      "created_by": "anonymous",
      "target_count": 1
    },
    "log_api": "/api/v1/scans/1/logs",
    "stream": "/api/v1/scans/1/stream",
    "task_api": "/api/v1/scans/1"
  }
}
```

- 错误码说明：
  - `40001`：目标为空、IPv4 数字范围非法、请求体非法、Interactsh 配置不合法，或截图采集/Pandora 过滤与离线 HTTP/禁用 HTTP 探测冲突
  - `50001`：任务入库失败或运行时目录创建失败

模板能力开关默认均为关闭。`allow_local_file_access`（对应 `-lfa`）只控制本地文件访问权限，不等同于 `enable_file_templates`；需要执行 File 模板时必须显式开启后者。Headless DAST 模板需要同时开启 `headless` 和 `dast`。启用 `project` 后，扫描前存活探测、Wappalyzer 被动指纹、扫描前主动指纹模板和主漏洞扫描都会使用同一 Project 缓存目录；未设置 `project_path` 时默认共享 `data/project`，如需任务隔离可为不同任务传入不同目录。

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/scans" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "demo-scan",
    "targets": ["https://example.com"],
    "notify_on_start": true,
    "preflight_fingerprint": false,
    "filter_pandora": true,
    "tags": ["cve"],
    "severities": ["high"],
    "interactsh_server": "https://oast.example.internal",
    "interactsh_token": "YOUR_TASK_TOKEN"
  }'
```

IPv4 范围请求示例（范围包含 30 个 IP，单 IP 和 CIDR 均与之重叠，最终 `target_count` 为 30）：

```json
{
  "targets": ["192.0.2.161-190", "192.0.2.170", "192.0.2.168/30"]
}
```

网段扫描请求示例（`192.0.2.1` 与网段重叠，展开去重后共 4 个目标，禁扫过滤后执行其中 3 个）：

```json
{
  "name": "cidr-scan",
  "targets": ["192.0.2.0/30", "192.0.2.1"],
  "exclude_targets": ["192.0.2.0"],
  "automatic_scan": true
}
```

## 10. 重新扫描任务

- 请求方法和路径：`POST /api/v1/scans/:id/rescan`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 原扫描任务 ID，路径参数，对应 `manscan_scan_tasks.id` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task": {
      "id": 2,
      "task_no": "d4l8h4crvimc0n1newid",
      "name": "demo-scan",
      "description": "",
      "status": "pending",
      "created_by": "anonymous"
    },
    "log_api": "/api/v1/scans/2/logs",
    "stream": "/api/v1/scans/2/stream",
    "task_api": "/api/v1/scans/2"
  }
}
```

- 说明：
  - 该接口会读取原任务在 `manscan_scan_tasks` 中保存的扫描配置，并创建一条新的扫描任务记录。
  - 自定义 Interactsh 服务地址、Token 或禁用开关会随原任务配置继承；Token 不会通过接口响应返回。
  - 新任务会生成新的 `id` 和 `task_no`，初始状态为 `pending`，不会继承原任务的 `started_at`、`finished_at`、运行日志、进度快照或结果统计。
  - 新任务的名称、描述、创建人、目标、模板筛选、协议筛选、并发、限速、代理、headless 等扫描配置与原任务保持一致。
  - 该接口不同于 `/api/v1/scans/:id/resume`；`resume` 只恢复暂停任务并继续使用原任务 ID，`rescan` 始终创建新任务并重新发起完整扫描。

- 错误码说明：
  - `40001`：任务 ID 非法，或原任务中保存的目标配置为空
  - `40401`：原任务不存在
  - `50001`：新任务入库失败、运行时目录创建失败或重新扫描任务失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/scans/1/rescan"
```

## 11. 获取扫描任务配置

- 请求方法和路径：`GET /api/v1/scans/:id/config`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 原扫描任务 ID，路径参数，对应 `manscan_scan_tasks.id` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task": {
      "id": 1,
      "task_no": "d4l8h4crvimc0n1abcde",
      "name": "demo-scan",
      "description": "",
      "status": "success",
      "created_by": "anonymous",
      "critical_count": 0,
      "high_count": 1,
      "medium_count": 2,
      "low_count": 0,
      "info_count": 3,
      "tech_count": 4,
      "plugin_count": 50,
      "target_count": 1
    },
    "config": {
      "name": "demo-scan",
      "description": "",
      "created_by": "anonymous",
      "targets": ["https://example.com"],
      "inline_targets_list": "https://example.com\n",
      "exclude_targets": [],
      "block_resolved_ips": false,
      "tags": ["cve"],
      "include_ids": ["CVE-2026-0001"],
      "severities": ["high"],
      "protocols": ["http"],
      "automatic_scan": false,
      "notify_on_start": true,
      "preflight_fingerprint": true,
      "screenshot_capture": true,
      "filter_pandora": true,
      "dast": false,
      "enable_code_templates": false,
      "enable_file_templates": false,
      "interactsh_server": "https://oast.example.internal",
      "interactsh_token": "YOUR_TASK_TOKEN",
      "no_interactsh": false,
      "rate_limit": 500,
      "template_threads": 25,
      "timeout": 10,
      "headless": false,
      "proxy": []
    }
  }
}
```

- 说明：
  - 该接口会读取原任务在 `manscan_scan_tasks` 中保存的目标、模板筛选、协议筛选、并发、限速、代理、通知开关、截图采集、headless、DAST、Code/File 模板开关等扫描配置，用于前端回填“重新创建扫描任务”表单。
  - `config` 字段使用创建扫描任务接口的请求结构，前端可在用户确认或调整后提交给 `POST /api/v1/scans`。
  - 该接口只读取配置，不创建新任务，不恢复任务，也不会继承原任务的运行日志、进度快照或结果统计。

- 错误码说明：
  - `40001`：任务 ID 非法，或原任务中保存的目标配置为空
  - `40401`：原任务不存在
  - `50001`：获取任务扫描配置失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/scans/1/config"
```

## 12. 取消扫描任务

- 请求方法和路径：`POST /api/v1/scans/:id/cancel`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 任务 ID，路径参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task_id": 1,
    "status": "running",
    "cancel_requested": true
  }
}
```

- 说明：
  - 当任务仍在执行时，接口会立即返回受理结果，并向扫描子进程发出取消信号；响应中的 `status` 保留任务取消前的当前状态，最终状态会在子进程退出后更新为 `cancelled`。
  - 当任务已经是 `cancelled` 状态时，接口会直接返回当前状态。
  - 当任务已经是 `paused` 状态时，接口会直接将其收口为 `cancelled`，不会再恢复执行。
  - 当数据库中任务仍是 `pending` 或 `running`，但运行态已经丢失时，接口会直接将任务收口为 `cancelled`。
  - Unix 系统取消时会终止扫描进程组，包括 `go run` 启动器及其扫描子进程，避免启动器退出后实际扫描仍继续执行。
  - 运行态丢失后，详情、日志、列表和订阅返回的进度终态以数据库状态为准；旧 `progress.json` 中的 `running` 不会覆盖已落库的 `cancelled` 等终态，请求计数仍予以保留。

- 错误码说明：
  - `40001`：任务 ID 非法，或任务已结束且不支持再次取消
  - `40401`：任务不存在
  - `50001`：取消请求落库失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/scans/1/cancel"
```

## 13. 暂停扫描任务

- 请求方法和路径：`POST /api/v1/scans/:id/pause`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 任务 ID，路径参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task_id": 1,
    "status": "running",
    "pause_requested": true
  }
}
```

- 说明：
  - 当任务仍在执行时，接口会立即返回受理结果，并向该任务所属进程组发送中断信号，等待扫描子进程优雅退出并写出 `resume` 进度文件。
  - 响应中的 `status` 保留任务暂停前的当前状态，最终状态会在子进程退出后更新为 `paused`。
  - 暂停后的任务不会新建记录，后续恢复时会继续使用同一个任务 ID、同一个运行目录和同一个 `resume` 文件。

- 错误码说明：
  - `40001`：任务 ID 非法，或任务当前状态不支持暂停
  - `40401`：任务不存在
  - `50001`：暂停请求处理失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/scans/1/pause"
```

## 14. 恢复扫描任务

- 请求方法和路径：`POST /api/v1/scans/:id/resume`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 任务 ID，路径参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task_id": 1,
    "status": "running",
    "resume_requested": true
  }
}
```

- 说明：
  - 只有 `paused` 状态的任务可以恢复。
  - 恢复时不会创建新任务，而是基于原任务配置重新启动扫描子进程，并继续使用原任务运行目录中的 `resume` 文件。
  - 恢复受理后，任务状态会原子更新为 `running`，避免恢复过程中在 `pending` 与 `running` 之间反复切换。
  - 重复恢复同一个任务时，只有第一个仍处于 `paused` 状态的请求会被受理，后续请求会按“不支持恢复”返回。

- 错误码说明：
  - `40001`：任务 ID 非法，或任务当前状态不支持恢复
  - `40401`：任务不存在
  - `50001`：恢复请求处理失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/scans/1/resume"
```

## 15. 获取扫描任务详情

- 请求方法和路径：`GET /api/v1/scans/:id`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 任务 ID，路径参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task": {
      "id": 1,
      "task_no": "d4l8h4crvimc0n1abcde",
      "name": "demo-scan",
      "description": "",
      "status": "running",
      "created_by": "anonymous",
      "started_at": "2026-06-09T21:00:00+08:00",
      "critical_count": 0,
      "high_count": 1,
      "medium_count": 2,
      "low_count": 0,
      "info_count": 3,
      "tech_count": 4,
      "plugin_count": 50,
      "target_count": 1,
      "alive_hosts": 1,
      "unresponsive_hosts": 0
    },
    "progress": {
      "hosts": 1,
      "alive_hosts": 1,
      "unresponsive_hosts": 0,
      "templates": 50,
      "total_requests": 100,
      "pre_cluster_total_requests": 120,
      "requests": 10,
      "matched": 1,
      "errors": 0,
      "percent": 10,
      "progress_status": "running",
      "last_updated_at": "2026-06-09T21:01:00+08:00",
      "last_message": "扫描进度更新",
      "last_event_seq": 3,
      "finished": false,
      "finished_status": "running"
    }
  }
}
```

- 说明：
  - `progress.templates` 和 `task.plugin_count` 表示本次扫描实际可执行的唯一漏洞模版数量；对于扫描前预探测确认 `http_alive=false` 的目标，HTTP、Headless 以及包含 HTTP/Headless 请求的模版不会计入。多目标扫描按“至少有一个目标可执行”计数，不按目标重复累加。
  - `progress.requests` 表示扫描进程实际发出的请求数，会排除项目缓存、模板聚类等没有真实出网的请求。
  - `progress.total_requests` 表示本次任务按模板和目标、过滤结果以及模板聚类后的逻辑请求总数，同时包含 naabu 主机存活探测、端口探测、扫描前 Wappalyzer 直连探测以及主动指纹模板阶段产生的逻辑请求；前置探测中的每次实际请求尝试都会计入最终总量，但在 scanner 给出确定可执行总量前不会单独提前返回。
  - `progress.pre_cluster_total_requests` 表示同一执行范围在模板聚类前的预估逻辑请求总数，仅用于请求节省量统计，不参与 `progress.percent` 计算。
  - `progress.percent` 的范围由 `progress.progress_stage` 决定：`port_scan` 时为端口阶段自身的预计完成度，`main_scan` 时为整项任务的逻辑完成度；不能直接用 `requests / total_requests` 计算。切换阶段时百分比可以重新计算，不保证跨阶段单调递增。
  - 新增可选字符串 `progress.progress_stage`：`host_discovery`（主机发现）、`port_scan`（端口识别）、`preflight`（扫描前资产/指纹处理）、`main_scan`（主扫描）；历史记录可能没有此字段。请求方法、路径、参数和错误码不变，适用于任务详情、日志查询与 SSE 中的 `progress`。
  - naabu 的实际请求数按实际发起的**逻辑探测尝试**统计：每次 ICMP/ARP/NDP 探测、每个 TCP SYN/ACK 探测、TCP Connect、UDP 数据探测各计一次；包含无响应、连接失败、扫描重试及 TCP 复验。SYN 批发送在首次实际尝试发送时按探测数计数，不按批次数计数，尚未提交发送的队列不计数；不统计操作系统 TCP 重传、握手 ACK 或底层发送重试为额外逻辑请求。被禁扫或因已确认开放而跳过的探测不增加实际请求数。被动查询按 HTTP 尝试（含重试）计数。
  - 端口阶段先累加请求数和逻辑总量，整体 `total_requests` / `pre_cluster_total_requests` 在主扫描确认总量前不返回数值；主机发现期间不显示百分比，端口识别期间提供阶段百分比（结束前最多 99%，该阶段正常退出后为 100%）。预估基于存活 IP、禁扫过滤后的端口和重试次数，复验量随发现结果补充；跳过的已开放端口只推进逻辑完成量。达到时间预算或暂停的未执行部分不计入最终累加量，阶段结束不表示已覆盖所有原计划端口。
  - `host_discovery`、`port_scan`、`preflight` 中尚未知的总量显式返回 `null`；`host_discovery` / `preflight` 的 `percent` 也返回 `null`，用于清空前端合并 SSE 对象时保留的旧数值。主扫描自动映射期间未知字段仍可省略；客户端应将缺失和 `null` 都显示为 `--`。端口阶段百分比不要求整体预估总数已知。
  - `progress.port_scan_total_requests`（整数或 `null`）是独立的端口阶段预估请求总数，在 `progress_stage=port_scan` 时立即返回，不必等待整体总量确定，已确定的 `0` 也明确返回。主动扫描按每个禁扫分组的“参与端口扫描的 IP 数 × 过滤后的端口数 × 配置重试轮次”求和；启用主机发现时仅使用发现后存活 IP。被动查询初始按查询 IP 数估算；运行中实际新增的 TCP 复验和额外查询尝试会补充阶段预估。该字段不包含前面的主机发现请求，也不替代整体 `total_requests`，时间预算可能使实际执行量低于配置预估。
  - 离开端口阶段时，`port_scan_total_requests` 显式返回 `null`，避免 SSE 合并保留旧值；端口阶段暂停或运行态恢复时保留该阶段预估，旧记录没有统计值时为 `null`。前端可在 `progress_stage=port_scan` 时用独立的“端口阶段预估请求数”展示此字段，进入后续阶段后隐藏该项；整体预估项继续读取 `total_requests`。请求路径、方法、参数和错误码均不变。
  - “端口扫描请求统计更新”常规日志及 `port_scan_progress` 推送间隔为 10 秒，只在统计发生变化时输出；阶段边界、结束或异常退出前的最后一批计数立即推送。分组完成不会绕过常规输出间隔。内部仍逐次累计探测，不影响计数精度。任务运行态保存累计值，复用已完成的端口缓存不再次累加；暂停后重新执行的探测作为新请求计入，已完成阶段不会重算。历史任务不会补算旧的 naabu 请求。
  - `task.alive_hosts` 和 `task.unresponsive_hosts` 按实际参与扫描前 HTTP/HTTPS 探测的原始输入目标去重计数，不按探测端口数计数。一个目标任一 HTTP/HTTPS 端点探测成功即计入 `alive_hosts`；全部端点探测失败才计入 `unresponsive_hosts`，两者互斥。探测成功指获得有效 HTTP 响应，不要求状态码为 2xx；“无响应”不代表其他协议服务不可用。
  - 例如 10 个域名中，5 个 HTTPS 成功、1 个 HTTPS 失败但 HTTP 成功、4 个 HTTP/HTTPS 均失败，返回 `alive_hosts: 6`、`unresponsive_hosts: 4`。两者之和为实际已探测的唯一目标数；禁扫排除或未执行 HTTP/HTTPS 探测的目标不计入。显式不同端口或 URL 的输入仍按独立目标处理。
  - 存活统计在探测完成后立即通过任务详情、日志接口和 SSE 推送，已探测到的 `0` 也会明确返回；复用前置探测缓存时采用相同口径。已完成历史任务保存的旧统计不会自动重算。
  - `progress.alive_hosts` 和 `progress.unresponsive_hosts` 是同一组存活探测统计的进度快照字段；探测尚未完成时字段不返回。
  - 自动模版映射的指纹识别阶段中，`progress_status` 为 `calculating`，此时 `total_requests` 和 `percent` 不返回数值，`last_message` 仍为“扫描进度更新”；全部目标完成指纹识别并得到映射模版后，`progress_status` 变为 `running`，再开始返回稳定的预估总请求数和完成度。单个目标完成映射后，其漏洞模版可以先行执行。
  - 非自动模版映射任务的扫描前存活探测和主动指纹识别阶段会先累计实际请求数，但不提前公开阶段性 `total_requests`；主漏洞 scanner 发布选中漏洞模版的确定总量后，再一次性返回“naabu 主机发现与端口探测 + 存活探测 + 主动指纹识别 + 选中漏洞模版”的总请求数。
  - `preflight_fingerprint=false` 时不产生前置主动指纹阶段的请求数；存活探测、Wappalyzer 被动识别和主扫描请求统计仍按实际执行阶段累计，自动模版映射统计逻辑不变。
  - `progress.matched` 表示服务端保留的去重后结果数量。

端口阶段进度示例（通过现有任务详情/日志接口或 SSE 获取，无新增请求参数）：

```json
{"progress":{"requests":120,"total_requests":null,"pre_cluster_total_requests":null,"port_scan_total_requests":300,"percent":40,"progress_status":"calculating","progress_stage":"port_scan","finished":false}}
```

- 错误码说明：
  - `40001`：任务 ID 非法
  - `40401`：任务不存在
  - `50001`：查询任务失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/scans/1"
```

## 16. 获取扫描任务日志

- 请求方法和路径：`GET /api/v1/scans/:id/logs`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 任务 ID，路径参数 |
| `offset` | `int64` | 否 | 日志偏移，默认 `0`，含义取决于 `direction` |
| `limit` | `int` | 否 | 返回数量，范围 `1-1000`，默认 `200` |
| `direction` | `string` | 否 | 读取方向，可选 `forward` 或 `before`；运行中任务默认 `forward`，已结束任务默认 `before` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "task": {
      "id": 1,
      "task_no": "d4l8h4crvimc0n1abcde",
      "name": "demo-scan",
      "description": "",
      "status": "running",
      "created_by": "anonymous",
      "critical_count": 0,
      "high_count": 1,
      "medium_count": 2,
      "low_count": 0,
      "info_count": 3,
      "tech_count": 4,
      "plugin_count": 50,
      "target_count": 1,
      "alive_hosts": 1,
      "unresponsive_hosts": 0
    },
    "progress": {
      "alive_hosts": 1,
      "unresponsive_hosts": 0,
      "requests": 10,
      "matched": 1,
      "errors": 0,
      "percent": 10
    },
    "events": [
      {
        "seq": 1,
        "time": "2026-06-09T21:00:00+08:00",
        "level": "info",
        "type": "task_started",
        "message": "扫描任务开始执行"
      }
    ],
    "next_offset": 1,
    "has_more": false
  }
}
```

- 说明：
  - `direction=forward` 用于按序向后读取增量日志，返回 `seq > offset` 的事件；`next_offset` 表示本次已处理的最大 `seq`，下一次请求可直接作为 `offset` 传回。
  - `direction=before` 用于向前翻旧日志，返回 `seq < offset` 的最近一页可见事件；当 `offset=0` 时返回当前尾部最近一页；`next_offset` 表示本页最早可见事件的 `seq`，下一次请求可直接作为 `offset` 继续翻更早日志。
  - 运行中任务也支持 `direction=before`，可用于浏览器刷新后从尾部向前回补历史日志。
  - 扫描执行失败时，原始日志中的 `level=error`、`type=task_failed` 事件包含失败阶段和返回的原因，例如 `扫描任务执行失败: 扫描子进程退出异常: exit status 7`；结束时的 `progress.last_message` 保留该失败摘要。日志查询接口默认过滤 `warn/error` 事件，唯一例外是下述逐目标截图失败事件；扫描器错误详情也不会覆盖运行中的 `progress.last_message`。
  - 扫描器错误会同时写入任务原始日志和服务端结构化日志，后者的 `msg` 为 `scan task scanner error`，通过 `task_id` 关联任务，`event_type` 标识来源，`diagnostic` 保存具体报错。支持 stdout/stderr 中的错误级别消息、无标准前缀的 stderr（例如编译错误、panic 堆栈）和 `error.log` 中的扫描请求错误。原始日志可通过下载接口获取；历史任务不会补写服务端诊断日志。
  - `result` 类型事件可能包含 `tags`、`result_key`、`template_id`、`severity` 字段：`tags` 用于记录该命中结果的模板标签；`result_key` 为后端生成的不透明结构化去重键，前端只应作为稳定标识使用，不应解析其内部格式；`template_id` 和 `severity` 分别表示命中模板 ID 与严重级别。
  - 目标命中 `exclude_targets` 禁扫规则时，会在任何前置探测前产生 `level=info`、`type=target_excluded` 的事件，`message` 包含被跳过的目标和首次命中的规则。被排除目标不参与扫描前 HTTP/Wappalyzer 探测、截图采集或主扫描；全部目标被排除时跳过执行并将实际插件数量设为 `0`。
  - 当任务开启 `matcher_status` 时，模板匹配失败会以 `level=info`、`type=match_failure` 输出为调试日志；这类事件不计入 `progress.matched`，不写入漏洞结果。
  - 截图阶段每个目标完成后立即输出最终结果，无须等待其他目标完成。以下事件在增量查询、历史分页和 SSE 中均可见，`message` 包含域名和端口，不包含图片 Base64；不会改变漏洞命中数、扫描请求错误数或任务状态。

| `type` | `level` | 触发条件与消息示例 | 展示规则 |
| --- | --- | --- | --- |
| `asset_domain_screenshot_target_succeeded` | `info` | 截图与入库均成功：`域名 app.example.test:443 截图获取成功，已保存到数据库` | 绿色背景 |
| `asset_domain_screenshot_target_failed` | `error` | 浏览器初始化、最终采集或入库失败：`域名 app.example.test:443 截图获取失败：页面截图失败，页面截图为空白` | 红色背景 |
| `asset_domain_screenshot_target_skipped` | `info` | 正在处理的目标因取消或暂停中止：`域名 app.example.test:443 截图采集已中止（任务取消或暂停）` | 普通背景，不标为失败 |

浏览器初始化失败时，为本批所有目标分别输出失败事件；单目标重试期间不输出最终失败，重试结束后仅记录一次最终结果。数据库失败不会输出成功事件。取消后尚未分派的目标不产生采集结果事件。对外失败原因使用固定描述，浏览器/数据库原始异常仍由原有服务端日志记录。旧任务不会补写逐目标截图结果。

前端通过 `ScanTaskDetailPage.vue` 的 `logRowClasses` 根据 `type` 生成样式类，无须解析中文消息。`manscan-fe/src/styles/scans.css` 与 `src/styles/dark-mode.css` 已分别配置截图成功绿色背景、截图失败红色背景，适配经典手绘和深邃沉稳的明亮/暗夜模式；中止事件保持普通日志样式。文字消息同时保留成功/失败说明，不单靠颜色表达状态。

- 错误码说明：
  - `40001`：任务 ID、`offset`、`limit` 或 `direction` 非法
  - `40401`：任务不存在
  - `50001`：查询任务或读取日志失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/scans/1/logs?offset=0&limit=100"
curl "http://127.0.0.1:8686/api/v1/scans/1/logs?direction=before&offset=0&limit=100"
```

## 17. 订阅扫描任务日志流

- 请求方法和路径：`GET /api/v1/scans/:id/stream`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 任务 ID，路径参数 |
| `offset` | `int64` | 否 | 日志续传偏移，默认 `0`；流会先补发 `seq > offset` 的快照事件，再推送后续实时事件 |

- 响应格式：
  - 使用 `SSE`（`text/event-stream`）返回
  - 首个事件为 `snapshot`
  - 后续事件为 `event`
  - `port_scan_result` 在端口发现时立即推送，不等待端口阶段结束或 10 秒统计周期；开启 TCP 复验时先展示待复验发现，再通过 `port_scan_verified` / `port_scan_verification_failed` 展示复验结果，详见端口扫描执行语义
  - `progress` 与 `result` 类型事件会额外携带最新的 `task` 统计快照，便于前端实时刷新漏洞数、指纹数、目标数和插件数
  - `asset_domain_probe_finished` 类型事件会额外携带最新的 `task` 和 `progress` 快照，前端可在扫描前资产存活探测结束后立即刷新存活主机数和无响应主机数
  - `result` 类型事件中的 `event.tags` 为该命中结果的模板标签，包含 `tech`、`detect` 或 `favicon` 任一标签时计入 `tech_count`
  - `result` 类型事件中的 `event.result_key` 为后端生成的不透明结构化去重键，历史统计恢复、实时日志去重和续传补发均以该字段为准；`event.template_id` 与 `event.severity` 用于结构化统计分类。
  - 开启 `matcher_status` 后产生的 `match_failure` 事件只用于展示匹配失败调试信息，不会触发漏洞命中统计刷新
  - 任务结束后发送 `complete`。请求到没有该任务本地运行态的服务实例时，如果数据库状态仍为活动状态，SSE 每 2 秒轮询并发送任务快照，不会提前发送 `complete`；终态变化后发送最终快照和 `complete`
  - SSE 默认过滤 `warn/error` 事件，包括 `task_failed`，不推送扫描器具体报错；唯一例外是 `level=error`、`type=asset_domain_screenshot_target_failed`，其消息只包含域名、失败阶段和固定原因描述。逐目标截图成功、失败、中止事件与日志查询接口采用相同格式和背景色规则，补发和实时推送均保留。`complete` 消息不包含诊断详情。扫描执行失败后，可通过任务详情或日志查询接口的 `progress.last_message` 获取失败阶段及退出原因摘要；扫描器诊断详情只记录在服务端日志与任务原始日志中。

- `snapshot` 示例：

```text
event: snapshot
data: {"task":{"id":1,"status":"running","critical_count":0,"high_count":1,"medium_count":2,"low_count":0,"info_count":3,"tech_count":4,"plugin_count":50,"target_count":1},"progress":{"percent":10},"events":[{"seq":1,"level":"info","type":"task_started","message":"扫描任务开始执行"}],"nextOffset":1}
```

- `event` 示例：

```text
event: event
data: {"task_id":1,"seq":2,"level":"info","type":"progress","message":"扫描进度更新","task":{"id":1,"status":"running","critical_count":0,"high_count":1,"medium_count":2,"low_count":0,"info_count":3,"tech_count":4,"plugin_count":50,"target_count":1,"alive_hosts":1,"unresponsive_hosts":0},"progress":{"hosts":1,"alive_hosts":1,"unresponsive_hosts":0,"templates":50,"total_requests":100,"pre_cluster_total_requests":120,"requests":10,"matched":1,"errors":0,"percent":10,"progress_status":"running","last_updated_at":"2026-06-09T21:01:00+08:00","last_message":"扫描进度更新","last_event_seq":2,"finished":false,"finished_status":"running"},"nextOffset":2}
```

`asset_domain_probe_finished` 事件示例：

```text
event: event
data: {"task_id":1,"seq":3,"level":"info","type":"asset_domain_probe_finished","message":"扫描前域名资产存活 & 指纹探测完成，本次扫描存活 1 个","task":{"id":1,"status":"running","critical_count":0,"high_count":0,"medium_count":0,"low_count":0,"info_count":0,"tech_count":0,"plugin_count":0,"target_count":1,"alive_hosts":1,"unresponsive_hosts":0},"progress":{"hosts":0,"alive_hosts":1,"unresponsive_hosts":0,"requests":1,"matched":0,"errors":0,"progress_status":"calculating","last_updated_at":"2026-06-09T21:00:02+08:00","last_message":"扫描前域名资产存活 & 指纹探测完成，本次扫描存活 1 个，不存活 0 个","last_event_seq":3,"finished":false,"finished_status":"running"},"nextOffset":3}
```

- `result` 事件示例：

```text
event: event
data: {"task_id":1,"seq":3,"level":"match","type":"result","message":"[HTTP 安全响应头缺失][strict-transport-security] 命中 [http://example.com/]","task":{"id":1,"status":"running","critical_count":0,"high_count":1,"medium_count":2,"low_count":0,"info_count":4,"tech_count":4,"plugin_count":50,"target_count":1},"event":{"seq":3,"time":"2026-06-09T21:01:02+08:00","level":"match","type":"result","message":"[HTTP 安全响应头缺失][strict-transport-security] 命中 [http://example.com/]","tags":["cve"],"result_key":"vulnerability\\u001fhttp-missing-security-headers\\u001fhttps://example.com\\u001fhttps://example.com\\u001fstrict-transport-security\\u001f","template_id":"http-missing-security-headers","severity":"high"},"nextOffset":3}
```

- `match_failure` 事件示例：

```text
event: event
data: {"task_id":1,"seq":4,"level":"info","type":"match_failure","message":"[HTTP 安全响应头缺失][info][strict-transport-security] 匹配失败 http://example.com/","nextOffset":4}
```

- 错误码说明：
  - `40001`：任务 ID 或 `offset` 非法
  - `40401`：任务不存在
  - `50001`：建立流或序列化事件失败

- 使用示例：

```bash
curl -N "http://127.0.0.1:8686/api/v1/scans/1/stream?offset=1"
```

### 扫描任务漏洞报告导出

报告导出采用数据库队列异步执行。原 `GET /api/v1/scans/:id/report` 同步下载接口已替换为下述 POST 创建接口，旧 GET 不再提供服务。所有报告接口都需要 `Authorization: Bearer <token>`，沿用扫描任务的登录可见范围。

#### 创建报告导出任务

- 请求方法和路径：`POST /api/v1/scans/:id/report`
- 请求体：无。每次调用创建一条独立导出记录，不复用之前的结果。

| 参数 | 位置 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- | --- |
| `id` | path | int64 | 是 | 大于 0 的扫描任务 ID |

成功返回 HTTP 202 和统一 JSON，创建请求不等待 Word 生成：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": "a1b2c3d4e5f60718293a4b5c6d7e8f901",
    "scan_task_id": 42,
    "task_name": "示例扫描任务",
    "status": "queued",
    "created_at": "2026-12-14T16:00:00+08:00",
    "finished_at": null,
    "download_url": "",
    "error_message": ""
  }
}
```

报告记录字段（列表、详情与创建返回一致）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | string | 32 位小写十六进制随机报告 ID，与扫描任务 ID 不同 |
| `scan_task_id` | int64 | 来源扫描任务 ID |
| `task_name` | string | 创建导出任务时保存的扫描任务名称 |
| `status` | string | `queued` 排队、`running` 生成中、`completed` 完成、`failed` 失败、`deleting` 删除清理中 |
| `created_at` | string | 导出记录创建时间，RFC3339 |
| `finished_at` | string/null | 生成成功或失败的结束时间，排队和生成中为 null |
| `download_url` | string | 仅完成状态返回带鉴权的相对下载路径；其他状态为空字符串 |
| `error_message` | string | 失败时的固定错误说明，不暴露数据库错误或本地路径；正常为空字符串 |

失败时返回下方统一错误结构：400/40001（扫描 ID 非法）、401/40101（未登录）、404/40401（扫描任务不存在）、500/50001（创建失败）、503/50301（服务不可用）。

使用示例：

```bash
curl --fail -X POST -H "Authorization: Bearer $TOKEN" \
  "https://scanner.example.test/api/v1/scans/42/report"
```

#### 查询报告列表

- 请求方法和路径：`GET /api/v1/scan-reports`

| 参数 | 位置 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- | --- |
| `page` | query | int | 否 | 默认 1，范围 1～1000000 |
| `page_size` | query | int | 否 | 默认 20，范围 1～100 |
| `scan_task_id` | query | int64 | 否 | 按来源扫描任务 ID 精确筛选，须大于 0 |
| `task_name` | query | string | 否 | 按保存的任务名称模糊筛选，去首尾空白后最多 1024 字节 |
| `status` | query | string | 否 | 按上述五种状态之一筛选，忽略大小写及首尾空白 |

成功返回 HTTP 200，`data` 为 `{ "page": 1, "page_size": 20, "total": 1, "total_pages": 1, "items": [报告记录] }`。按 `created_at DESC, id DESC` 排序，空列表的 `items` 为 `[]`。`deleting` 记录在清理完成前仍可查询。错误：400/40001（筛选或分页非法）、401/40101、500/50001、503/50301。

```bash
curl --fail -H "Authorization: Bearer $TOKEN" \
  "https://scanner.example.test/api/v1/scan-reports?scan_task_id=42&status=completed&page=1&page_size=20"
```

#### 查询报告详情

- 请求方法和路径：`GET /api/v1/scan-reports/:report_id`
- 参数：`report_id`（path，string，必填），32 位小写十六进制报告 ID。
- 成功响应：HTTP 200，统一 JSON 的 `data` 为一条报告记录，可用于轮询生成状态。
- 错误：400/40001（报告 ID 非法）、401/40101、404/40401（报告不存在）、500/50001、503/50301。

```bash
curl --fail -H "Authorization: Bearer $TOKEN" \
  "https://scanner.example.test/api/v1/scan-reports/a1b2c3d4e5f60718293a4b5c6d7e8f901"
```

#### 下载已生成报告

- 请求方法和路径：`GET /api/v1/scan-reports/:report_id/download`
- 参数：`report_id`（path，string，必填），32 位小写十六进制报告 ID。
- 成功响应：HTTP 200，直接返回 `application/vnd.openxmlformats-officedocument.wordprocessingml.document` 文件流，不包装 JSON。`Content-Disposition` 附件名为 `<任务名称>漏洞扫描报告.docx`（非法文件名字符替换为 `_`，超长名称截短），`Cache-Control: no-store`。
- 下载只读取已保存的文件，不重新扫描、不重新生成报告；`download_url` 不是无需登录的公开文件地址。
- 错误：400/40001（报告 ID 非法）、401/40101、404/40401（记录或文件不存在）、503/50301（报告未完成、失败、正在删除或服务不可用）、500/50001（读取失败）。

```bash
curl --fail -H "Authorization: Bearer $TOKEN" \
  "https://scanner.example.test/api/v1/scan-reports/a1b2c3d4e5f60718293a4b5c6d7e8f901/download" \
  --output "漏洞扫描报告.docx"
```

#### 删除报告

- 请求方法和路径：`DELETE /api/v1/scan-reports/:report_id`
- 参数：`report_id`（path，string，必填），32 位小写十六进制报告 ID。无请求体。
- 成功响应：HTTP 200，`{ "code": 0, "message": "success", "data": { "id": "a1b2c3d4e5f60718293a4b5c6d7e8f901", "deleted": true } }`。此时数据库记录及该报告的本地目录（包含完成文件和临时文件）均已删除。
- 支持删除任意状态。先将记录置为 `deleting` 并撤销后台任务租约，阻止继续发布报告，再清理目录、删除记录；后台任务不会重新创建被删目录。已开始传输的文件可能继续下载完成。
- 清理失败返回 500/50001，保留 `deleting` 状态供再次 DELETE 或后台自动重试，不返回成功。删除不存在的记录返回 404/40401。
- 其他错误：400/40001（报告 ID 非法）、401/40101、500/50001（数据库操作失败）、503/50301（服务不可用）。

```bash
curl --fail -X DELETE -H "Authorization: Bearer $TOKEN" \
  "https://scanner.example.test/api/v1/scan-reports/a1b2c3d4e5f60718293a4b5c6d7e8f901"
```

所有错误响应均为 `{ "code": 数值, "message": "错误说明", "data": null }`。

#### 报告内容与存储

- 数据表为 `manscan_scan_report_tasks`，服务启动时仅自动迁移这张新增报告表；也可预先执行 `server/migrations/create_scan_report_tasks.sql`。保存来源扫描 ID、名称、状态、创建/结束时间、下载地址，以及不对外暴露的文件名和执行租约。
- 文件位于服务根目录的 `data/scan-reports/<报告ID>/`。每个执行尝试先写临时文件，完整落盘后再发布完成状态与下载地址；文件路径不使用任务名称或客户端参数。每个实例串行处理导出任务，空闲时约每 2 秒领取任务；运行中每 10 秒续租，服务意外中断后租约超过 45 秒可被重新领取。待删除记录由后台重试清理。
- 多实例部署必须共享同一报告存储目录/卷。目录须持久化；仅保留数据库、丢失文件时下载返回 404，需要重新导出。
- 报告记录不随扫描任务删除而级联删除。已生成报告仍可查询、下载和删除；排队任务执行时若来源扫描任务已不存在，则生成失败并记录结束时间。
- 支持任意现存扫描任务，后台执行时读取当前已入库的漏洞。精确匹配 `latest_scan_task_id`，排除 `fixed`、`false_positive`，状态比较忽略大小写和首尾空白；保留其他状态。生成过程中数据可能继续变化，不提供创建请求时的数据库历史快照。
- 单位固定为 `度小满科技（北京）有限公司`，报告名称为任务名称加 `漏洞扫描报告`，文内时间使用北京时间。模板取自 `docs/度小满漏洞报告模板.docx` 及原 Word 版式，脱敏后内嵌于二进制，运行时不依赖 `docs`、Python 或 Office。封面展示报告标题、公司及评估时间，下一页直接进入正文。
- 各次导出独立保存结果；已生成文件不随之后的漏洞状态变化而改变。新导出按当前最近任务关联查询：漏洞被后续任务再次扫描后，旧任务的新报告不再包含它。
- 漏洞列表、风险和统计表按同一批过滤后记录计算，不使用历史命中计数。每条漏洞的详情表包含位置和类型标签；漏洞 TOP5 按模板 ID、名称、等级聚合。信息和未知等级计入总数。资产风险和漏洞等级分布表展示风险等级、数量和占比。
- 资产范围仅为这些漏洞涉及的资产，按端点、主机、位置依次取首个可用标识去重；标题、操作系统关联资产库当前值。识别产品来自漏洞的 `product`，服务按资产和协议去重，重复资产记录不会扩大漏洞数。
- 时间与扫描请求数读取任务及当前进度/结果，请求数包含各协议。缺失数据写为 `未记录`；扫描 URL 总数未记录时不伪造数据，资产详情 URL 数为关联漏洞中去重后的 HTTP(S) 位置数。无有效漏洞时也生成完整报告并明确标注。

## 18. 获取漏洞列表

- 请求方法和路径：`GET /api/v1/vulnerabilities`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `10` |
| `keyword` | `string` | 否 | 按漏洞名称或模板 ID 统一模糊搜索 |
| `asset_endpoint` | `string` / `string[]` | 否 | 按资产 Endpoint 模糊过滤（域名或 IP，可含端口），支持逗号分隔和多参数 |
| `status` | `string` / `string[]` | 否 | 按漏洞状态精确过滤，支持逗号分隔和多参数；状态值见下方漏洞状态说明 |
| `tag` / `tags` | `string` / `string[]` | 否 | 按漏洞标签过滤，支持逗号分隔和多参数 |
| `severity` / `level` | `string` / `string[]` | 否 | 按严重级别精确过滤，支持逗号分隔和多参数 |
| `template_id` | `string` / `string[]` | 否 | 按模板 ID 模糊过滤，支持逗号分隔和多参数 |
| `vulnerability_name` | `string` / `string[]` | 否 | 按漏洞名称模糊过滤，支持逗号分隔和多参数 |
| `latest_scan_task_name` | `string` / `string[]` | 否 | 按最近扫描任务名称模糊过滤，支持逗号分隔和多参数，前端选项来自 `/api/v1/scans/options/names` |
| `protocol` | `string` / `string[]` | 否 | 按协议类型精确过滤，支持逗号分隔和多参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 2,
    "totalPages": 1,
    "items": [
      {
        "id": 1,
        "name": "HTTP 安全响应头缺失",
        "severity": "high",
        "template_id": "http-missing-security-headers",
        "asset_path": "https://app.example.com/login",
        "asset_endpoint": "app.example.com:443",
        "asset_host": "192.0.2.10",
        "status": "unreviewed",
        "tags": ["cve", "kev"],
        "latest_scan_task_name": "demo-scan",
        "protocol": "http",
        "last_found_at": "2026-08-27T12:30:00+08:00"
      }
    ]
  }
}
```

- 说明：
  - 列表默认按严重级别从高到低排序：`critical`、`high`、`medium`、`low`、`info`、`unknown`；同级别按 `last_found_at DESC, id DESC` 排序。
  - `keyword` 匹配逻辑为 `vulnerability_name OR template_id` 模糊匹配，该 OR 条件与其他筛选条件整体做 AND 组合。
  - `severity`、`status`、`protocol` 为精确匹配；协议值按模板顶层执行块白名单归一化，例如 `network` 会按 `tcp` 处理。
  - 漏洞状态包括：`unreviewed` 未审核、`confirmed` 已确认、`ticketed` 已发单、`fixed` 已修复、`recurred` 复发、`false_positive` 误报、`ignored` 忽略、`risk_ignored` 有风险暂时忽略。同一漏洞指纹再次命中且未匹配自动忽略规则时，已修复漏洞变为复发并清空 `fixed_at`，其他状态保持不变。命中规则时按下文“可忽略漏洞规则”处理。
  - `asset_endpoint`、`template_id`、`vulnerability_name`、`latest_scan_task_name` 为大小写不敏感的模糊匹配。同一参数的多个值按 OR 匹配，不同参数按 AND 组合。
  - 资产筛选仅匹配 `asset_endpoint` 字段，不匹配解析得到的 `asset_host` 或完整路径 `asset_path`；例如 `app.example.test:443` 只匹配包含该端点的记录，输入 `app.example.test` 可匹配该域名的不同端口。原 `asset_host` 查询参数已移除，不再参与筛选；响应中的 `asset_host` 字段保留。
  - `tag` 和 `tags` 含义一致；`severity` 和 `level` 含义一致，前端任选一种命名即可。

- 错误码说明：
  - `40001`：分页参数非法，例如 `page` 非整数或 `page_size` 超过 `100`
  - `50001`：查询漏洞列表失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/vulnerabilities?page=1&page_size=20&keyword=security-header&asset_endpoint=app.example.test%3A443&status=unreviewed&severity=high&tag=cve&protocol=http"
```

- 前端实现需求：
  - 新增“漏洞查询”列表页，进入页面默认请求 `GET /api/v1/vulnerabilities?page=1&page_size=10`。
  - 表格列至少展示 `name`、`severity`、`template_id`、`asset_host`、`status`；建议同时展示 `latest_scan_task_name`、`protocol`、`last_found_at` 便于溯源。
  - “搜索漏洞名称或 Template ID”输入框统一传 `keyword=<输入值>`，前端不再自行判断传 `vulnerability_name` 还是 `template_id`。
  - 筛选区提供 `asset_endpoint`、`status`、`tags`、`severity`、`latest_scan_task_name`、`protocol`。扫描任务名称选项来自 `/api/v1/scans/options/names`，多选值用重复 query 参数或逗号分隔传给后端。
  - 资产筛选框文案改为“资产 Endpoint”。前端 `src/pages/VulnerabilitiesPage.vue` 中的提示文案、筛选状态和请求映射需同步调整；`src/api/vulnerabilities.js` 中列表及导出共用的查询参数由 `asset_host` 改为 `asset_endpoint`。
  - 翻页、修改每页数量、修改筛选条件时重新请求列表；筛选条件变化后将 `page` 重置为 `1`。
  - 严重级别建议按 `critical`、`high`、`medium`、`low`、`info`、`unknown` 做固定选项；状态建议按 `unreviewed`、`confirmed`、`ticketed`、`fixed`、`recurred`、`false_positive`、`ignored`、`risk_ignored` 做固定选项。

### 按资产查询漏洞列表

- 请求方法和路径：`GET /api/v1/vulnerabilities/by-asset`
- 说明：按一个域名资产的完整 Endpoint 或一个主机 IP 分页查询漏洞。必须且只能提供 `asset_endpoint` 或 `asset_host` 其中一个。查询会排除 `false_positive` 状态，其他状态（包括 `fixed`）仍会返回。
- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `asset_endpoint` | `string` | 与 `asset_host` 二选一 | 域名资产的完整 Endpoint，要求包含主机和端口，例如 `app.example.test:8375`；IPv6 Endpoint 使用方括号，例如 `[2001:db8::1]:8375` |
| `asset_host` | `string` | 与 `asset_endpoint` 二选一 | 主机资产 IP 地址，支持 IPv4 和 IPv6 |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `10` |

- 响应格式：成功时返回标准分页响应，`items` 使用漏洞列表字段，包含 `id`、`name`、`severity`、`template_id`、`asset_path`、`asset_endpoint`、`asset_host`、`status`、`tags`、`latest_scan_task_name`、`protocol` 和 `last_found_at`。

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 20,
    "total": 1,
    "totalPages": 1,
    "items": [
      {
        "id": 1,
        "name": "Example vulnerability",
        "severity": "high",
        "template_id": "example-template",
        "asset_path": "https://app.example.test/login",
        "asset_endpoint": "app.example.test:443",
        "asset_host": "192.0.2.15",
        "status": "unreviewed",
        "tags": [],
        "latest_scan_task_name": "example-scan",
        "protocol": "http",
        "last_found_at": "2026-12-09T10:00:00Z"
      }
    ]
  }
}
```
- 排序：在分页前先按严重级别 `critical`、`high`、`medium`、`low`、`info`、`unknown` 排序，其他等级排最后；同级按状态 `confirmed`（已确认）、`ticketed`（已发单）、`recurred`（复发）、`fixed`（已修复）、`unreviewed`（未审核）、`ignored`（忽略）、`risk_ignored`（有风险暂时忽略）、空值或其他未知状态排序；等级和状态相同时按 `last_found_at DESC, id DESC` 排序。等级和状态比较均不区分大小写。
- 错误码说明：
  - `40001`：资产参数缺失、同时提供两种资产参数、Endpoint 不完整、IP 非法或分页参数非法
  - `40101`：未登录或登录状态无效
  - `50001`：查询资产漏洞列表失败
- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/vulnerabilities/by-asset?asset_endpoint=app.example.test%3A8375&page=1&page_size=20"
curl "http://127.0.0.1:8686/api/v1/vulnerabilities/by-asset?asset_host=192.0.2.15&page=1&page_size=20"
```

## 18.1 导出漏洞筛选结果

- 请求方法和路径：`GET /api/v1/vulnerabilities/export`
- 请求参数：与列表接口使用相同的筛选语义，均为可选。多值参数支持逗号分隔和重复传入；`page`、`page_size` 可随列表请求传入，但导出始终包含全部筛选结果，不受分页限制。

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `keyword` | `string` | 否 | 漏洞名称或模板 ID 模糊搜索 |
| `asset_endpoint` | `string` / `string[]` | 否 | 资产 Endpoint 模糊匹配（域名或 IP，可含端口） |
| `status` | `string` / `string[]` | 否 | 漏洞状态精确匹配 |
| `tag` / `tags` | `string` / `string[]` | 否 | 漏洞标签匹配 |
| `severity` / `level` | `string` / `string[]` | 否 | 严重级别精确匹配 |
| `template_id` | `string` / `string[]` | 否 | 模板 ID 模糊匹配 |
| `vulnerability_name` | `string` / `string[]` | 否 | 漏洞名称模糊匹配 |
| `latest_scan_task_name` | `string` / `string[]` | 否 | 最近扫描任务名称模糊匹配 |
| `protocol` | `string` / `string[]` | 否 | 协议类型精确匹配 |
| `page` / `page_size` | `int` | 否 | 接收但不影响导出范围 |

- 响应格式：成功时返回 `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` 附件，文件名为 `vulnerabilities-YYYYMMDD-HHMMSS.xlsx`，不使用 JSON 响应封装。`vulnerabilities` 工作表每条漏洞一行，列为 `name`、`severity`、`template_id`、`asset_path`、`asset_endpoint`、`asset_host`、`status`、`tags`、`latest_scan_task_name`、`protocol`、`last_found_at`、`latest_scan_task_id`、`first_found_at`、`fixed_at`、`asset_port`、`description`、`impact`、`cvss_score`、`vendor`、`product`、`remediation`、`reference_links`、`extracted-results`、`payload`、`detail`、`vuln_fingerprint`。`name` 即漏洞名称，导出不再重复提供 `vulnerability_name`；仅排除漏洞主键 `id`。除 `extracted-results` 外，数组和对象以 JSON 文本保存；`extracted-results` 按提取原文写入文本单元格，单条结果直接输出，多条结果以换行分隔，没有结果时留空。JSON 格式的提取结果保留原有引号、反斜杠和内部换行，不再额外包装成字符串数组或进行 JSON 转义。例如单条提取结果 `[{"protocol":"tls"}]` 在单元格中仍为 `[{"protocol":"tls"}]`。时间为 RFC3339 格式，空值留空。顺序与列表相同。
- 工作表使用固定表头、交替底色和自动换行；主表行高 48 磅，长字段表行高 84 磅，列宽按内容类型设置。
- 超过单元格长度限制的内容在主表显示 `[see large_fields]`，完整内容分段写入 `large_fields` 工作表；该表的 `row` 指向主表行号，`field` 为字段名，按 `part` 升序拼接 `content` 即为原文。空结果仍返回带表头的文件。
- 文件包含原始漏洞详情，可能含请求、响应、Payload 中的敏感数据；此接口使用与漏洞列表相同的登录认证。前端应复用当前筛选参数请求该路径，并按二进制文件下载。
- 错误码说明：`50001` 表示创建文件、查询或生成 XLSX 失败；失败响应仍使用 `{ "code", "message", "data" }` JSON 格式。
- 使用示例：

```bash
curl -o vulnerabilities.xlsx "http://127.0.0.1:8686/api/v1/vulnerabilities/export?asset_endpoint=app.example.test%3A443&status=unreviewed&severity=high&tag=cve"
```

### 可忽略漏洞规则

服务启动时同步 `manscan_vulnerability_ignore_rules` 表。全局规则按 `template_id` 和 `network_scope` 精确匹配，模板 ID 区分大小写。同一模板可以分别配置内网和外网规则，名称和原因只用于展示。新增或更新时，在同一事务中按保存后的条件分批匹配漏洞库及更新状态。仅未审核、复发、有风险暂时忽略转为已忽略。未知区域及其他状态不变。变更范围或删除规则不会自动恢复之前已忽略的漏洞。保存时若需要读取网段且读取失败，或回填失败，整次写入回滚并返回 `50001`。

- 优先使用资产端点，缺失时使用资产主机。有效的多段域名中任一标签以 `-int` 结尾时按内网处理，其他多段域名按外网处理。域名同时带有解析 IP 时仍按域名判定。
- IP 按资产配置中心 `network` 网段的既有顺序取首个匹配区域。区域名去掉首尾空白后，只有精确等于 `外网EIP` 才按外网处理，其他已识别区域均按内网处理。未匹配网段、区域名为空或为 `未知`、网段配置读取失败时均不自动忽略。IPv4 和 IPv6 均不根据地址是否私有推断网络范围。
- 每批检出结果入库前读取对应规则。命中时新漏洞直接写为 `ignored`。已有 `ignored`、`confirmed`、`ticketed`、`fixed`、`false_positive` 保持原状态，已修复漏洞同时保留原 `fixed_at`。仅 `unreviewed`、`recurred`、`risk_ignored` 转为 `ignored`。照常更新最近发现时间等检出信息。规则查询失败时按原有逻辑入库。首次新增高危、严重漏洞的通知条件保持不变。

以下接口均需 Bearer 登录凭证。成功返回 HTTP 200 和 `{"code":0,"message":"success","data":...}`。错误响应的 `data` 为 `null`，`message` 为具体原因。公共错误码为 `40001`（参数错误）、`40101`（未登录或凭证失效）、`50001`（服务端处理失败）。写操作仅管理员可用，权限不足返回 `40301`。

#### 新增可忽略漏洞规则

`POST /api/v1/vulnerability-ignore-rules`

| JSON 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `template_id` | string | 是 | 取自检出记录，最多 255 字符，去除首尾空白后不能为空、含空白或控制字符，也不能是占位值 `unknown-template` |
| `network_scope` | string | 是 | `internal` 内网或 `external` 外网 |
| `vulnerability_name` | string | 否 | 漏洞名称，最多 255 字符，默认空字符串 |
| `reason` | string | 否 | 忽略原因，最多 500 字符，默认空字符串 |

请求示例及成功响应如下。相同模板与范围重复时返回 `40001`。

```http
POST /api/v1/vulnerability-ignore-rules
Content-Type: application/json

{"template_id":"demo-rule","network_scope":"internal","vulnerability_name":"示例漏洞","reason":"已完成内网风险评估"}
```

```json
{"code":0,"message":"success","data":{"id":12,"template_id":"demo-rule","network_scope":"internal","vulnerability_name":"示例漏洞","reason":"已完成内网风险评估","created_at":"2026-12-21T10:00:00+08:00","updated_at":"2026-12-21T10:00:00+08:00"}}
```

#### 从漏洞页面新建忽略策略

`POST /api/v1/vulnerability-ignore-rules/apply` 仅管理员可用。JSON 必填字符串 `template_id` 的校验同新增，必填字符串 `network_scope` 取 `internal`、`external` 或 `both`。可选字符串 `vulnerability_name` 最多 255 字符。无需提供原因。

```http
POST /api/v1/vulnerability-ignore-rules/apply
Content-Type: application/json

{"template_id":"demo-rule","network_scope":"both","vulnerability_name":"示例漏洞"}
```

```json
{"code":0,"message":"success","data":{"created_count":2,"ignored_count":5}}
```

`both` 对应内网和外网各一条记录，不含未知区域。仅补齐缺失的策略，保留已有策略的名称和原因，并对所选范围重新匹配存量漏洞。返回新增策略数 `created_count` 和本次转为已忽略的漏洞数 `ignored_count`，均为非负整数。参数错误返回 `40001`，登录失效返回 `40101`，无权限返回 `40301`，事务失败返回 `50001`。

#### 修改可忽略漏洞规则

`PUT /api/v1/vulnerability-ignore-rules/:id` 的路径参数 `id` 为必填正整数。JSON 请求字段、类型和必填项同新增，整体替换，省略的名称和原因会清空。成功时 `data` 为更新后的完整规则，格式同新增。重复规则返回 `40001`，记录不存在返回 `40401`。

```http
PUT /api/v1/vulnerability-ignore-rules/12
Content-Type: application/json

{"template_id":"demo-rule","network_scope":"external","reason":"已完成外网风险评估"}
```

#### 删除可忽略漏洞规则

`DELETE /api/v1/vulnerability-ignore-rules/:id` 的路径参数 `id` 为必填正整数，无请求体。示例请求 `DELETE /api/v1/vulnerability-ignore-rules/12` 成功时返回 `{"code":0,"message":"success","data":{"id":12}}`。记录不存在返回 `40401`。

#### 分页查询可忽略漏洞规则

`GET /api/v1/vulnerability-ignore-rules` 对所有已登录用户开放。

| 查询参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | int | 否 | 从 1 开始，默认 1，最大 2147483647 |
| `page_size` | int | 否 | 1 至 100，默认 10 |
| `template_id` | string | 否 | 精确匹配，最多 255 字符 |
| `network_scope` | string | 否 | `internal` 或 `external`，默认全部 |

示例请求 `GET /api/v1/vulnerability-ignore-rules?page=1&page_size=10&network_scope=internal&template_id=demo-rule`。按 ID 倒序，`items` 中每项与新增响应的 `data` 相同。分页或筛选参数非法返回 `40001`。空结果示例如下。

```json
{"code":0,"message":"success","data":{"page":1,"pageSize":10,"total":0,"totalPages":0,"items":[]}}
```

## 19. 更新漏洞状态

- 请求方法和路径：`PATCH /api/v1/vulnerabilities/:id/status`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 漏洞 ID，路径参数，必须为大于 `0` 的整数 |
| `status` | `string` | 是 | 请求体字段，漏洞状态，只允许 `unreviewed`、`confirmed`、`ticketed`、`fixed`、`recurred`、`false_positive`、`ignored`、`risk_ignored` |

- 请求体示例：

```json
{
  "status": "fixed"
}
```

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "status": "fixed",
    "fixed_at": "2026-08-28T18:30:00+08:00"
  }
}
```

- 说明：
  - 该接口只更新单个漏洞；如需批量更新，请使用 `PATCH /api/v1/vulnerabilities/status`。
  - 当 `status=fixed` 时，后端会将 `fixed_at` 更新为当前服务器时间。
  - 当 `status` 为其他任一允许状态时，后端会清空 `fixed_at`。
  - `risk_ignored` 表示风险仍存在、暂缓处理，与原 `ignored` 独立。仍计入资产风险、漏洞数量及扫描报告，再次扫描命中时若匹配可忽略漏洞规则则变为 `ignored`，否则保持该状态。没有自动到期或自动恢复逻辑，可通过同一接口手动切换状态。前后端需同步更新，无需数据库迁移。
  - 状态值会去除首尾空格并转为小写后保存。
  - 漏洞状态含义：`unreviewed` 未审核、`confirmed` 已确认、`ticketed` 已发单、`fixed` 已修复、`recurred` 复发、`false_positive` 误报、`ignored` 忽略、`risk_ignored` 有风险暂时忽略。

- 错误码说明：
  - `40001`：漏洞 ID 非法、请求体非法，或 `status` 不在允许范围内
  - `40401`：漏洞不存在
  - `50001`：更新漏洞状态失败

- 使用示例：

```bash
curl -X PATCH "http://127.0.0.1:8686/api/v1/vulnerabilities/1/status" \
  -H "Content-Type: application/json" \
  -d '{"status":"fixed"}'
```

- 暂时忽略风险示例：`PATCH /api/v1/vulnerabilities/1/status`，请求体 `{"status":"risk_ignored"}`；成功响应的 `data` 为 `{"id":1,"status":"risk_ignored","fixed_at":null}`。批量使用下述接口，传入 `{"ids":[1,2],"status":"risk_ignored"}`。

## 20. 批量更新漏洞状态

- 请求方法和路径：`PATCH /api/v1/vulnerabilities/status`

- 请求参数：

请求体为 JSON：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `ids` | `int64[]` | 是 | 漏洞 ID 列表，必须是 `1-1000` 个大于 `0` 的整数；重复 ID 会自动去重 |
| `status` | `string` | 是 | 漏洞状态，只允许 `unreviewed`、`confirmed`、`ticketed`、`fixed`、`recurred`、`false_positive`、`ignored`、`risk_ignored` |

- 请求体示例：

```json
{
  "ids": [1, 2, 3],
  "status": "confirmed"
}
```

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "ids": [1, 2, 3],
    "status": "confirmed",
    "fixed_at": null,
    "updated_count": 3
  }
}
```

- 说明：
  - 批量接口会先校验 `ids` 中的漏洞是否全部存在；只要有任一 ID 不存在，整批返回 `40401`，不会更新任何漏洞。
  - 当 `status=fixed` 时，后端会将本批漏洞的 `fixed_at` 更新为同一个当前服务器时间。
  - 当 `status` 为其他任一允许状态时，后端会清空本批漏洞的 `fixed_at`。
  - `updated_count` 表示本次确认并处理的漏洞数量，不受数据库“值未变化时 affected rows 为 0”的口径影响。

- 错误码说明：
  - `40001`：`ids` 为空、超过 `1000` 个、包含非法 ID、请求体非法，或 `status` 不在允许范围内
  - `40401`：`ids` 中至少有一个漏洞不存在
  - `50001`：批量更新漏洞状态失败

- 使用示例：

```bash
curl -X PATCH "http://127.0.0.1:8686/api/v1/vulnerabilities/status" \
  -H "Content-Type: application/json" \
  -d '{"ids":[1,2,3],"status":"confirmed"}'
```

## 21. 删除漏洞

- 请求方法和路径：`DELETE /api/v1/vulnerabilities`

- 请求参数：

请求体为 JSON：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 否 | 单个漏洞 ID，必须为大于 `0` 的整数；传入 `id` 时可不传 `ids` |
| `ids` | `int64[]` | 否 | 多个漏洞 ID，必须为大于 `0` 的整数；支持 `1-1000` 个 ID，重复 ID 会自动去重 |

- 请求体示例：

单个删除：

```json
{
  "id": 1
}
```

批量删除：

```json
{
  "ids": [1, 2, 3]
}
```

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "ids": [1, 2, 3],
    "deleted_count": 3
  }
}
```

- 说明：
  - 该接口按漏洞 ID 删除 `manscan_vulnerabilities` 中的漏洞记录。
  - `id` 与 `ids` 可二选一，也可以同时传入；后端会合并后按首次出现顺序去重。
  - 删除前会先校验合并后的漏洞 ID 是否全部存在；只要有任一 ID 不存在，整批返回 `40401`，不会删除任何漏洞。
  - `deleted_count` 表示本次确认并删除的漏洞数量。

- 错误码说明：
  - `40001`：请求体非法，或 `id` / `ids` 为空、超过 `1000` 个、包含非法 ID
  - `40401`：`id` / `ids` 中至少有一个漏洞不存在
  - `50001`：删除漏洞失败

- 使用示例：

```bash
curl -X DELETE "http://127.0.0.1:8686/api/v1/vulnerabilities" \
  -H "Content-Type: application/json" \
  -d '{"ids":[1,2,3]}'
```

## 22. 获取漏洞详情

- 请求方法和路径：`GET /api/v1/vulnerabilities/:id`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 漏洞 ID，必须为大于 `0` 的整数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "template_id": "http-missing-security-headers",
    "vulnerability_name": "HTTP 安全响应头缺失",
    "latest_scan_task_name": "demo-scan",
    "latest_scan_task_id": "42",
    "first_found_at": "2026-08-27T12:00:00+08:00",
    "last_found_at": "2026-08-27T12:30:00+08:00",
    "fixed_at": null,
    "status": "unreviewed",
    "asset_path": "https://app.example.com/login",
    "asset_endpoint": "app.example.com:443",
    "asset_host": "192.0.2.10",
    "asset_port": 8443,
    "tags": ["cve", "kev"],
    "severity": "high",
    "description": "漏洞描述",
    "impact": "漏洞影响",
    "cvss_score": 8.1,
    "protocol": "http",
    "vendor": "example-vendor",
    "product": "example-product",
    "remediation": "修复建议",
    "reference_links": ["https://example.com/ref"],
    "extracted-results": ["10.0.0.12", "192.168.1.20"],
    "payload": {
      "username": "admin",
      "password": "admin123"
    },
    "detail": {
      "request": {
        "1": "GET /login HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
        "2": "POST /login HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 7\r\n\r\npayload"
      },
      "response": {
        "1": "HTTP/1.1 200 OK\r\n\r\nfirst",
        "2": "HTTP/1.1 500 Internal Server Error\r\n\r\nsecond"
      },
      "curl-command": "curl -k https://app.example.com/login"
    },
    "vuln_fingerprint": "sha256-fingerprint"
  }
}
```

- 说明：
  - 详情接口按漏洞 ID 查询 `manscan_vulnerabilities` 中的单条记录，并返回漏洞表当前保存的完整业务字段。
  - `first_found_at` 表示首次发现时间，`last_found_at` 表示最近发现时间，列表页中的发现时间对应 `last_found_at`。
  - `tags`、`reference_links`、`extracted-results` 返回数组；`extracted-results` 保存 Nuclei 从响应中提取的结果，未提取到内容时为空数组。每条提取结果完整保存为一个字符串，内容中的逗号、JSON 结构和内部换行不会被拆成多条；密码盘点模板的单个 JSON 数组对应其中一个元素。此前已被按逗号拆分的历史数据需重新扫描更新，接口不猜测拼接缺失的内容。`payload` 和 `detail` 会在内容为合法 JSON 时返回解析后的对象或数组，否则返回原始字符串。
  - `payload` 保存 Nuclei 命中结果顶层 `meta` 的原始值；没有 `meta` 时返回 `null`。该字段可能包含命中的账号、密码、Token、注入语句或其他字典值，调用方必须限制访问权限并避免写入日志。
  - 当漏洞来自多步 HTTP POC 时，`detail.request` 和 `detail.response` 返回 JSON 对象，对象内部按 `1`、`2` 这样的编号键保存每一步请求/响应，便于前端按步骤展示完整请求链；历史记录中这两个字段若仍是嵌套 JSON 字符串，详情接口会在读取时兼容还原为对象。
  - `protocol` 返回值会按模板顶层执行块白名单归一化，例如 `requests` 会返回为 `http`。

- 错误码说明：
  - `40001`：漏洞 ID 非法，例如不是整数或小于等于 `0`
  - `40401`：漏洞不存在
  - `50001`：查询漏洞详情失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/vulnerabilities/1"
```

已有数据库部署需先执行 `docs/SQL/alter_manscan_vulnerabilities_add_payload.sql`；新建数据库使用更新后的 `docs/SQL/create_manscan_vulnerabilities.sql`。

## 23. 批量删除扫描任务

- 请求方法和路径：`DELETE /api/v1/scans`

- 请求参数：

请求体为 JSON，支持以下字段：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 否 | 单个扫描任务 ID |
| `ids` | `int64[]` | 否 | 批量扫描任务 ID 列表，支持一次删除多个任务 |

单个删除：

```json
{
  "id": 1
}
```

批量删除：

```json
{
  "ids": [1, 2, 3]
}
```

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "ids": [1, 2, 3],
    "deleted_count": 3
  }
}
```

- 说明：
  - 该接口会同时删除 `manscan_scan_tasks` 中的任务记录和 `manscan_task_results` 中对应的结果记录。
  - `id` 与 `ids` 可二选一，也可以同时传入；后端会合并后按首次出现顺序去重。
  - 删除前会先校验合并后的任务 ID 是否全部存在；只要有任一 ID 不存在，整批返回 `40401`，不会删除任何任务。
  - 仅支持删除 `success`、`failed`、`cancelled`、`paused` 状态的扫描任务，`pending` 和 `running` 任务需要先取消后再删除。
  - 删除时会清理对应的运行期目录、原始日志压缩包、请求/响应压缩包和内存态数据，不再保留日志、进度和恢复文件。

- 错误码说明：
  - `40001`：请求体非法，或 `id` / `ids` 为空、超过 `1000` 个、包含非法 ID，或任务状态不支持删除
  - `40401`：`id` / `ids` 中至少有一个扫描任务不存在
  - `50001`：删除扫描任务失败

- 使用示例：

```bash
curl -X DELETE "http://127.0.0.1:8686/api/v1/scans" \
  -H "Content-Type: application/json" \
  -d '{"ids":[1,2,3]}'
```

## 24. 下载扫描任务请求/响应压缩包

- 请求方法和路径：`GET /api/v1/scans/:id/responses/archive`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 扫描任务 ID，路径参数 |

- 响应格式：
  - 成功时直接返回 zip 文件流，不使用统一 JSON 包裹。
  - 响应头包含 `Content-Type: application/zip`。
  - 响应头包含 `Content-Disposition: attachment; filename="<任务ID>.zip"`。

- 说明：
  - 该接口会先校验 `manscan_scan_tasks` 中是否存在对应任务，再下载 `data/responses/<任务ID>.zip`。
  - 只有任务已生成请求/响应压缩包时才能下载；未开启“保存请求/响应”、任务尚未完成压缩、或压缩包已被清理时会返回 `40401`。
  - 下载内容为任务结束后由服务端归档生成的 zip，zip 内部保留 `<任务ID>/http/`、`<任务ID>/dns/`、`<任务ID>/tcp/`、`<任务ID>/ssl/`、`<任务ID>/javascript/` 等协议目录结构。

- 错误码说明：
  - `40001`：任务 ID 非法
  - `40401`：任务不存在，或请求/响应压缩包不存在
  - `50001`：读取或下载请求/响应压缩包失败

- 使用示例：

```bash
curl -OJ "http://127.0.0.1:8686/api/v1/scans/1/responses/archive"
```

## 25. 下载扫描任务原始日志压缩包

- 请求方法和路径：`GET /api/v1/scans/:id/raw-logs/archive`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 扫描任务 ID，路径参数 |

- 响应格式：
  - 成功时直接返回 zip 文件流，不使用统一 JSON 包裹。
  - 响应头包含 `Content-Type: application/zip`。
  - 响应头包含 `Content-Disposition: attachment; filename="<任务ID>.zip"`。

- 说明：
  - 该接口会先校验 `manscan_scan_tasks` 中是否存在对应任务，再将 `data/runtime/<任务ID>` 实时压缩为 `data/runtime/<任务ID>.zip` 并返回。
  - zip 内部保留 `<任务ID>/` 根目录，包含该任务运行期间生成的 `events.jsonl`、`match.log`、`error.log`、`progress.json`、`resume.cfg` 等原始运行文件；实际内容以对应 runtime 目录当前存在的文件为准。
  - 原始 runtime 目录不会因下载而删除；当任务不存在或 `data/runtime/<任务ID>` 不存在时返回 `40401`。

- 错误码说明：
  - `40001`：任务 ID 非法
  - `40401`：任务不存在，或扫描原始日志目录不存在
  - `50001`：压缩或下载扫描原始日志失败

- 使用示例：

```bash
curl -OJ "http://127.0.0.1:8686/api/v1/scans/225/raw-logs/archive"
```

## 26. 获取资产配置中心列表

- 请求方法和路径：`GET /api/v1/asset-config-centers`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页条数，最小为 `1`，最大为 `100`，默认 `10` |
| `item_name` | `string` / `string[]` | 否 | 按项名称模糊过滤，支持逗号分隔和多参数 |
| `big_category` | `string` / `string[]` | 否 | 按大分类模糊过滤，支持逗号分隔和多参数 |
| `small_category` | `string` / `string[]` | 否 | 按小分类模糊过滤，支持逗号分隔和多参数 |
| `status` | `string` / `string[]` | 否 | 按状态过滤，支持 `enabled` 和 `disabled`，支持逗号分隔和多参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 2,
    "totalPages": 1,
    "items": [
      {
        "id": 1,
        "item_name": "登录页配置",
        "big_category": "前端",
        "small_category": "页面",
        "status": "enabled",
        "description": "登录页相关配置"
      }
    ]
  }
}
```

- 错误码说明：
  - `40001`：请求参数格式不正确，例如 `page` 或 `page_size` 非整数，或 `page_size` 超出 `1-100`
  - `50001`：查询资产配置中心列表失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/asset-config-centers?page=1&page_size=10&item_name=登录&status=enabled"
```

## 27. 获取资产配置中心小分类列表

- 请求方法和路径：`GET /api/v1/asset-config-centers/options/small-categories`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `big_category` | `string` / `string[]` | 是 | 大分类，支持逗号分隔和多参数，返回这些大分类下去重后的小分类列表 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "items": ["api", "web"]
  }
}
```

- 错误码说明：
  - `40001`：`big_category` 为空或请求参数格式不正确
  - `50001`：查询资产配置中心小分类列表失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/asset-config-centers/options/small-categories?big_category=app"
```

## 28. 新增资产配置项

- 请求方法和路径：`POST /api/v1/asset-config-centers`

- 管理员可新增任意分类。资产维护喵只能新增全局扫描白名单，`big_category` 去除首尾空白后须精确等于 `scanDisabled`。

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `item_name` | `string` | 是 | 项名称，表内全局唯一 |
| `big_category` | `string` | 是 | 大分类 |
| `small_category` | `string` | 是 | 小分类 |
| `status` | `string` | 是 | 状态，可选值：`enabled`、`disabled` |
| `description` | `string` | 否 | 说明 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "item_name": "demo.example.test",
    "big_category": "scanDisabled",
    "small_category": "示例分组",
    "status": "enabled",
    "description": "示例白名单"
  }
}
```

- 错误码说明：
  - `40001`：请求体非法，必填字段为空，`status` 不合法，或 `item_name` 已存在
  - `40101`：未登录或凭证失效
  - `40301`：当前角色无新增权限，或目标分类超出授权范围
  - `50001`：新增资产配置项失败

- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/asset-config-centers" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"item_name":"demo.example.test","big_category":"scanDisabled","small_category":"示例分组","status":"enabled","description":"示例白名单"}'
```

## 29. 编辑资产配置项

- 请求方法和路径：`PUT /api/v1/asset-config-centers/:id`

- 管理员可编辑任意分类。资产维护喵只能编辑已有的全局扫描白名单记录，原记录和更新后的 `big_category` 必须均为 `scanDisabled`。允许修改项名称、小分类、启停状态和说明。

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 资产配置项 ID，路径参数 |
| `item_name` | `string` | 是 | 项名称，表内全局唯一 |
| `big_category` | `string` | 是 | 大分类 |
| `small_category` | `string` | 是 | 小分类 |
| `status` | `string` | 是 | 状态，可选值：`enabled`、`disabled` |
| `description` | `string` | 否 | 说明 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "item_name": "demo.example.test",
    "big_category": "scanDisabled",
    "small_category": "示例分组",
    "status": "disabled",
    "description": "暂不启用"
  }
}
```

- 错误码说明：
  - `40001`：路径 ID 非法，请求体非法，必填字段为空，`status` 不合法，或 `item_name` 已存在
  - `40101`：未登录或凭证失效
  - `40301`：当前角色无编辑权限，或原分类、目标分类任一超出授权范围
  - `40401`：资产配置项不存在
  - `50001`：编辑资产配置项失败

- 使用示例：

```bash
curl -X PUT "http://127.0.0.1:8686/api/v1/asset-config-centers/1" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"item_name":"demo.example.test","big_category":"scanDisabled","small_category":"示例分组","status":"disabled","description":"暂不启用"}'
```

## 30. 删除资产配置项

- 请求方法和路径：`DELETE /api/v1/asset-config-centers/:id`

- 仅管理员可删除。资产维护喵也不能删除全局扫描白名单记录。

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `int64` | 是 | 资产配置项 ID，路径参数 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "deleted_count": 1
  }
}
```

- 错误码说明：
  - `40001`：路径 ID 非法
  - `40101`：未登录或凭证失效
  - `40301`：当前用户不是管理员
  - `40401`：资产配置项不存在
  - `50001`：删除资产配置项失败

- 使用示例：

```bash
curl -X DELETE "http://127.0.0.1:8686/api/v1/asset-config-centers/1" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## 31. 获取域名资产清单

- 请求方法和路径：`GET /api/v1/domain-assets`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `10` |
| `keyword` | `string` | 否 | 按域名或站点标题模糊搜索 |
| `owner` | `string` | 否 | 按负责人模糊筛选 |
| `title` | `string` | 否 | 按站点标题模糊筛选 |
| `region` | `string` | 否 | 按区域模糊筛选 |
| `asset_address` | `string` | 否 | 按资产地址模糊筛选，当前对应 `domain` 字段 |
| `risk_level` | `string` / `string[]` | 否 | 按最高风险等级筛选，支持 `critical`、`high`、`medium`、`low`、`info`，支持逗号分隔和多参数 |
| `has_vulnerability` | `bool` | 否 | 按是否存在漏洞筛选，`true` 表示 `vulnerability_count > 0`，`false` 表示 `vulnerability_count = 0` |
| `has_component` | `bool` | 否 | 按是否存在存活组件筛选，`true` 表示 `component_count > 0`，`false` 表示 `component_count = 0` |
| `is_alive` | `bool` | 否 | 按存活状态筛选 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 1,
    "totalPages": 1,
    "items": [
      {
        "id": 1,
        "domain": "app.example.com:443",
        "asset_address": "app.example.com:443",
        "owner": "安全团队",
        "title": "Example App",
        "first_alive_at": "2026-09-22T10:00:00+08:00",
        "last_alive_at": "2026-09-22T11:00:00+08:00",
        "region": "internal",
        "risk_level": "critical",
        "has_form": true,
        "has_upload": false,
        "has_admin": false,
        "has_uc_login": true,
        "has_baidu_login": false,
        "manual_note": "",
        "http_status_code": 200,
        "request": "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\n\r\n<html>Example App</html>",
        "is_alive": true,
        "vulnerability_count": 2,
        "critical_count": 1,
        "high_count": 1,
        "medium_count": 0,
        "low_count": 0,
        "component_count": 3
      }
    ]
  }
}
```

- 说明：
  - 域名资产在扫描前 HTTP 探测完成后同步存活状态：成功取得响应的地址设为 `is_alive=true`，本次已检查但未取得响应的已有地址设为 `is_alive=false`；任务成功结束时不再重复同步域名存活状态。
  - 非 HTTP 服务指纹命中明确的域名端口（例如 `sip.example.test:5060`）时，组件表和域名主表均使用完整的 `域名:端口`；HTTP 前置缓存不会覆盖该服务端口。主记录缺失时，与组件在同一事务中补建，`title` 固定为 `非 HTTP 服务`，`is_alive=true`，首次及最近存活时间为补建时间，HTTP 状态码、请求和响应不填充；已有主记录的标题、探测信息和时间不被补建操作覆盖。此类服务命中不改变任务的 HTTP 存活/无响应目标统计，纯 IP 服务仍归入主机及端口资产。
  - `first_alive_at` 记录首次探测存活的同步时间，已有值不覆盖；`last_alive_at` 记录最近一次探测存活的扫描前同步时间。探测不存活时保留两个时间字段的原值。
  - `request`、`response` 分别表示该域名资产最近一次探测保存的请求与响应原文；没有记录时返回空字符串。
  - `has_form`、`has_upload`、`has_admin`、`has_uc_login`、`has_baidu_login` 为可空布尔值；数据库值为 `NULL` 时接口返回 `null`，`false` 表示已确认不存在。
  - `vulnerability_count` 表示漏洞表中 `asset_endpoint` 等于当前域名资产 `domain` 且状态不是 `fixed`（已修复）、`false_positive`（误报）的记录数量；`ignored`（忽略）、`risk_ignored`（有风险暂时忽略）仍计入。
  - `critical_count`、`high_count`、`medium_count`、`low_count` 表示上述关联漏洞中各严重等级的数量，按漏洞表 `severity` 字段统计。漏洞数量、各级数量和风险等级均使用同一状态过滤口径，状态匹配不区分大小写。
  - `risk_level` 表示当前资产的最高风险等级，按 `critical > high > medium > low` 取值；存在漏洞但没有可识别等级时返回 `unknown`，没有漏洞时返回 `info`。
  - `component_count` 表示域名组件表中 `domain` 等于当前域名资产 `domain` 且 `is_alive = true` 的组件数量。
  - 组件在扫描前被动指纹识别或后续指纹结果写入时更新 `last_found_at`；`first_found_at` 仅在首次发现时设置。单个目标完成主动指纹识别或自动模板映射的指纹识别后，立即将该地址本次未识别到的旧组件设为 `is_alive=false`，不改动其发现时间；未启用这两类识别时不执行旧组件失活检查。任务成功结束时不再重复同步组件或改写 `last_found_at`。
  - `has_vulnerability`、`risk_level` 筛选及资产导出沿用上述状态过滤口径。
  - `title`、`region` 为模糊筛选；`risk_level=high` 仅返回最高风险等级为高危的资产，存在严重漏洞的资产会归入 `critical`。
  - 列表默认按最近存活时间和 ID 倒序排序。
  - 当前后端表结构没有 `organization`、`scan_task`、`business_system` 字段，因此这些前端筛选项不会作为服务端查询条件。

- 错误码说明：
  - `40001`：分页参数非法，或 `is_alive`、`has_vulnerability`、`has_component` 不是布尔值
  - `50001`：获取域名资产清单失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/domain-assets?page=1&page_size=10&keyword=example&title=Portal&region=internal&risk_level=high&has_vulnerability=true&has_component=true"
```

## 31.1 导出域名资产清单

- 请求方法和路径：`GET /api/v1/domain-assets/export`
- 请求参数：与域名资产列表使用同一筛选语义。所有参数均可选；`page`、`page_size` 可随列表请求传入，但不限制导出范围。

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `keyword` | `string` | 否 | 域名或站点标题模糊搜索 |
| `owner` | `string` | 否 | 负责人模糊筛选 |
| `title` | `string` | 否 | 站点标题模糊筛选 |
| `region` | `string` | 否 | 区域模糊筛选 |
| `asset_address` | `string` | 否 | 域名地址模糊筛选 |
| `risk_level` | `string` / `string[]` | 否 | 最高风险等级筛选，支持逗号分隔或重复参数 |
| `has_vulnerability` | `bool` | 否 | 是否存在漏洞 |
| `has_component` | `bool` | 否 | 是否存在存活组件 |
| `is_alive` | `bool` | 否 | 是否存活 |
| `page` / `page_size` | `int` | 否 | 接收但不影响导出范围 |

- 响应格式：成功返回 XLSX 附件，`Content-Type` 为 `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`，文件名为 `domain-assets-YYYYMMDD-HHMMSS.xlsx`。`domain_assets` 工作表每条匹配资产一行，按列表顺序排列，列为 `domain`、`owner`、`title`、`first_alive_at`、`last_alive_at`、`region`、`risk_level`、`has_form`、`has_upload`、`has_admin`、`has_uc_login`、`has_baidu_login`、`manual_note`、`http_status_code`、`request`、`response`、`is_alive`、`vulnerability_count`、`critical_count`、`high_count`、`medium_count`、`low_count`、`component_count`、`service_assets`、`title_histories`。`domain` 即列表中的 `asset_address`，不重复导出；不包含主键 `id`。
- `service_assets` 和 `title_histories` 包含详情接口对应的完整数组，保存为 JSON 文本。统计列和 `risk_level` 使用列表接口口径；可空字段留空，时间为 RFC3339 文本。工作表沿用漏洞导出的列宽、行高、冻结首行、交替底色和长字段分段规则；超长内容存入 `large_fields` 工作表。无匹配结果时仍返回带表头的文件。
- 错误码说明：`40001` 表示布尔筛选值非法；`50001` 表示创建文件、查询或生成 XLSX 失败，错误响应使用 `{ "code", "message", "data" }` JSON 格式。
- 使用示例：

```bash
curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" -o domain-assets.xlsx "http://127.0.0.1:8686/api/v1/domain-assets/export?owner=team&risk_level=high&has_component=true"
```

## 32. 获取域名资产详情

- 请求方法和路径：`GET /api/v1/domain-assets/detail`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `domain` | `string` | 是 | 域名资产地址，需与 `manscan_asset_domain.domain` 完全一致，例如 `app.example.com:443` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "domain": "app.example.com:443",
    "owner": "安全团队",
    "title": "Example App",
    "first_alive_at": "2026-09-22T10:00:00+08:00",
    "last_alive_at": "2026-09-22T11:00:00+08:00",
    "region": "internal",
    "has_form": true,
    "has_upload": false,
    "has_admin": false,
    "has_uc_login": true,
    "has_baidu_login": false,
    "manual_note": "",
    "http_status_code": 200,
    "request": "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
    "response": "HTTP/1.1 200 OK\r\n\r\n<html>Example App</html>",
    "is_alive": true,
    "risk_level": "critical",
    "vulnerability_count": 2,
    "service_assets": [
      {
        "app_name": "nginx",
        "app_version": "1.24",
        "last_found_at": "2026-09-22T11:00:00+08:00",
        "first_found_at": "2026-09-22T10:00:00+08:00",
        "is_alive": true
      }
    ],
    "title_histories": [
      {
        "history_title": "Example App",
        "is_alive": true,
        "first_title_created_at": "2026-09-22T10:00:00+08:00",
        "latest_title_alive_at": "2026-09-22T11:00:00+08:00"
      }
    ]
  }
}
```

- 说明：
  - `is_alive`、`first_alive_at`、`last_alive_at` 与域名资产清单采用相同的扫描前探测及非 HTTP 服务补建口径；任务结束时不再重写 `last_alive_at`。非 HTTP 服务补建记录以完整 `域名:端口` 查询，标题为 `非 HTTP 服务`，组件按相同端点关联。
  - `service_assets` 来自 `manscan_asset_domain_service_assets`，按当前域名精确匹配 `domain` 字段。
  - `service_assets[].first_found_at` 仅记录首次发现时间；`last_found_at` 在扫描前被动识别或后续指纹结果写入时更新。新识别到的组件立即设为 `is_alive=true`；启用主动指纹识别或自动模板映射时，每个目标的指纹识别完成后，立即将该地址本次未识别到的旧组件设为 `is_alive=false`，但保留两个发现时间。未启用这两类识别时不执行旧组件失活检查；任务成功结束时不再重复同步或改写 `last_found_at`。
  - `service_assets[].app_version` 为可空字符串；未识别到版本时返回 `null`。
  - 指纹版本优先采用 `组件名:版本` 的显式归属；多个组件时，可使用模板 `info.metadata.product` 将合法的纯版本、通用 `version:版本`（含带引号的 JSON 字段片段）或可规范化的版本横幅归给同名组件。product 去除首尾空白并忽略大小写后必须与已有组件精确匹配，不推断别名、不新增组件，也不把版本复制给其他标签；同一结果含多个不同的待归属版本时，不通过 product 推断。单组件保持原有版本解析规则，显式组件版本优先于推断版本。
  - product 优先读取扫描结果 `info.metadata.product`；该字段缺失或为空字符串时，使用模板详情中解析自 `metadata.product` 的 Product。非字符串、多值或无法匹配的 product 不用于多组件版本归属。更新服务后需再次扫描才能补充版本，历史空版本不会自动回填。
  - SSH 指纹的 `service_assets[].app_version` 包含软件名称和版本，例如 `OpenSSH 7.4`、`WeOnlyDo 2.4.3`。
  - `title_histories` 来自 `manscan_asset_domain_title_history`，按当前域名精确匹配 `domain` 字段。
  - `vulnerability_count` 表示漏洞表中 `asset_endpoint` 等于当前域名资产 `domain` 的记录数量，但不统计 `status` 为 `fixed`（已修复）、`false_positive`（误报）的漏洞；`ignored`（忽略）、`risk_ignored`（有风险暂时忽略）仍计入，与列表口径一致。
  - `risk_level` 表示过滤上述状态后的最高风险等级，按 `critical > high > medium > low` 取值；存在漏洞但没有可识别等级时返回 `unknown`，没有漏洞时返回 `info`。
  - 组件数组默认按 `is_alive`、`last_found_at` 和 ID 倒序排序；标题历史数组默认按 `is_alive`、`latest_title_alive_at` 和 ID 倒序排序。
  - 主表中的可空字符串字段没有记录时返回空字符串；可空时间和状态码没有记录时返回 `null`。

- 错误码说明：
  - `40001`：`domain` 参数为空
  - `40401`：域名资产不存在
  - `50001`：获取域名资产详情失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/domain-assets/detail?domain=app.example.com:443"
```

## 33. 修改域名资产人工备注

- 请求方法和路径：`PATCH /api/v1/domain-assets/manual-note`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `domain` | `string` | 是 | 域名资产地址，需与 `manscan_asset_domain.domain` 完全一致，例如 `app.example.com:443` |
| `asset_address` | `string` | 否 | `domain` 的兼容别名；当 `domain` 为空时生效 |
| `manual_note` | `string` | 否 | 人工备注，服务端会去除首尾空白，最多 5000 个字符；传空字符串或仅空白字符串表示清空备注 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "domain": "app.example.com:443",
    "manual_note": "重点关注登录入口"
  }
}
```

- 错误码说明：
  - `40001`：请求体格式错误、`domain` 为空或 `manual_note` 超过 5000 个字符
  - `40401`：域名资产不存在
  - `50001`：更新域名资产人工备注失败

- 使用示例：

```bash
curl -X PATCH "http://127.0.0.1:8686/api/v1/domain-assets/manual-note" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"app.example.com:443","manual_note":"重点关注登录入口"}'
```

清空备注示例：

```bash
curl -X PATCH "http://127.0.0.1:8686/api/v1/domain-assets/manual-note" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"app.example.com:443","manual_note":""}'
```

## 34. 获取主机资产清单

- 请求方法和路径：`GET /api/v1/host-assets`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页数量，范围 `1-100`，默认 `10` |
| `keyword` | `string` | 否 | 按 IP 模糊搜索 |
| `owner` | `string` | 否 | 按负责人模糊筛选 |
| `os_type` | `string` | 否 | 按操作系统类型模糊筛选 |
| `region` | `string` | 否 | 按区域模糊筛选 |
| `asset_address` | `string` | 否 | 按资产地址模糊筛选，当前对应 `ip_address` 字段 |
| `risk_level` | `string` / `string[]` | 否 | 按最高风险等级筛选，支持 `critical`、`high`、`medium`、`low`、`info`，支持逗号分隔和多参数 |
| `has_vulnerability` | `bool` | 否 | 按是否存在漏洞筛选，`true` 表示 `vulnerability_count > 0`，`false` 表示 `vulnerability_count = 0` |
| `has_port` | `bool` | 否 | 按是否存在存活端口筛选，`true` 表示 `port_count > 0`，`false` 表示 `port_count = 0` |
| `is_alive` | `bool` | 否 | 按存活状态筛选 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 1,
    "totalPages": 1,
    "items": [
      {
        "id": 1,
        "ip_address": "10.0.100.123",
        "asset_address": "10.0.100.123",
        "region": "生产区",
        "owner": "安全团队",
        "os_type": "linux",
        "os_version": "5.15",
        "scan_created_at": "2026-10-10T10:00:00+08:00",
        "last_alive_at": "2026-10-10T11:00:00+08:00",
        "manual_note": "",
        "is_alive": true,
        "related_domains": "app.example.com",
        "risk_level": "critical",
        "vulnerability_count": 2,
        "critical_count": 1,
        "high_count": 1,
        "medium_count": 0,
        "low_count": 0,
        "port_count": 3
      }
    ]
  }
}
```

- 说明：
  - `vulnerability_count` 表示漏洞表中 `asset_host` 等于当前主机 `ip_address` 且状态不是 `fixed`（已修复）、`false_positive`（误报）的记录数量；`ignored`（忽略）、`risk_ignored`（有风险暂时忽略）仍计入。
  - `critical_count`、`high_count`、`medium_count`、`low_count` 表示上述关联漏洞中各严重等级的数量，按漏洞表 `severity` 字段统计。漏洞数量、各级数量和风险等级均使用同一状态过滤口径，状态匹配不区分大小写。
  - `risk_level` 表示当前资产的最高风险等级，计算方式暂时与域名资产一致：按 `critical > high > medium > low` 取值；存在漏洞但没有可识别等级时返回 `unknown`，没有漏洞时返回 `info`。
  - `port_count` 表示主机端口表中 `ip_address` 等于当前主机 `ip_address` 且 `is_alive = true` 的不同 `port_number` 数量；同一端口数字的多个协议或服务名只计 1 个。
  - `has_vulnerability`、`risk_level` 筛选及资产导出沿用上述状态过滤口径。
  - `os_type`、`region` 为模糊筛选；`risk_level=high` 仅返回最高风险等级为高危的资产，存在严重漏洞的资产会归入 `critical`。
  - 列表默认按最近存活时间和 ID 倒序排序。

- 错误码说明：
  - `40001`：分页参数非法，或 `is_alive`、`has_vulnerability`、`has_port` 不是布尔值
  - `50001`：获取主机资产清单失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/host-assets?page=1&page_size=10&keyword=10.0.100&os_type=linux&region=生产&risk_level=critical&has_vulnerability=true&has_port=true"
```

## 34.1 导出主机资产清单

- 请求方法和路径：`GET /api/v1/host-assets/export`
- 请求参数：与主机资产列表使用同一筛选语义。所有参数均可选；`page`、`page_size` 可随列表请求传入，但不限制导出范围。

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `keyword` | `string` | 否 | IP 地址模糊搜索 |
| `owner` | `string` | 否 | 负责人模糊筛选 |
| `os_type` | `string` | 否 | 操作系统类型模糊筛选 |
| `region` | `string` | 否 | 区域模糊筛选 |
| `asset_address` | `string` | 否 | IP 地址模糊筛选 |
| `risk_level` | `string` / `string[]` | 否 | 最高风险等级筛选，支持逗号分隔或重复参数 |
| `has_vulnerability` | `bool` | 否 | 是否存在漏洞 |
| `has_port` | `bool` | 否 | 是否存在存活端口 |
| `is_alive` | `bool` | 否 | 是否存活 |
| `page` / `page_size` | `int` | 否 | 接收但不影响导出范围 |

- 响应格式：成功返回 XLSX 附件，`Content-Type` 为 `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`，文件名为 `host-assets-YYYYMMDD-HHMMSS.xlsx`。`host_assets` 工作表每条匹配资产一行，按列表顺序排列，列为 `ip_address`、`region`、`owner`、`os_type`、`os_version`、`scan_created_at`、`last_alive_at`、`manual_note`、`is_alive`、`related_domains`、`risk_level`、`vulnerability_count`、`critical_count`、`high_count`、`medium_count`、`low_count`、`port_count`、`ports`。`ip_address` 即列表中的 `asset_address`，不重复导出；不包含主键 `id`。
- `ports` 包含详情接口对应的完整端口数组，包括非存活记录，保存为 JSON 文本；`port_count` 只统计存活记录中去重后的端口数字。统计列和 `risk_level` 使用列表接口口径；可空字段留空，时间为 RFC3339 文本。工作表沿用漏洞导出的列宽、行高、冻结首行、交替底色和长字段分段规则；超长内容存入 `large_fields` 工作表。无匹配结果时仍返回带表头的文件。
- 错误码说明：`40001` 表示布尔筛选值非法；`50001` 表示创建文件、查询或生成 XLSX 失败，错误响应使用 `{ "code", "message", "data" }` JSON 格式。
- 使用示例：

```bash
curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" -o host-assets.xlsx "http://127.0.0.1:8686/api/v1/host-assets/export?os_type=linux&has_port=true&risk_level=critical"
```

## 35. 获取主机资产详情

- 请求方法和路径：`GET /api/v1/host-assets/detail`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `ip_address` | `string` | 是 | 主机资产 IP 地址，需与 `manscan_asset_host.ip_address` 完全一致，例如 `10.0.100.123` |
| `asset_address` | `string` | 否 | `ip_address` 的兼容别名；当 `ip_address` 为空时生效 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "ip_address": "10.0.100.123",
    "region": "生产区",
    "owner": "安全团队",
    "os_type": "linux",
    "os_version": "5.15",
    "scan_created_at": "2026-10-10T10:00:00+08:00",
    "last_alive_at": "2026-10-10T11:00:00+08:00",
    "manual_note": "",
    "is_alive": true,
    "related_domains": "app.example.com",
    "risk_level": "high",
    "vulnerability_count": 2,
    "ports": [
      {
        "port_protocol": "tcp",
        "port_number": 8080,
        "service_name": "http",
        "app_name": "nginx",
        "app_version": "1.24",
        "is_alive": true,
        "is_high_risk_port": false,
        "last_alive_at": "2026-10-10T11:00:00+08:00",
        "port_created_at": "2026-10-10T10:00:00+08:00"
      }
    ]
  }
}
```

- 说明：
  - `ports` 来自 `manscan_asset_host_port`，按当前主机精确匹配 `ip_address` 字段；同一 IP、协议、端口可按不同 `service_name` 返回多条记录。
  - `ports[].port_protocol` 表示传输层协议（`tcp` / `udp`），不是模板执行类型。`jdwp`、`mssql`、`openssh`、`rsync` 指纹即使来自未声明传输协议的 `javascript` 模板，也会按已识别的服务补充为 `tcp`，同样适用于非标准端口；明确提供的传输协议优先，MSSQL Browser 的 `udp` 标签仍保留为 `udp`。结果及其元数据中的 `tls` / `ssl` 按传输层归一为 `tcp`。更新服务后需再次扫描确认，已有空协议记录不会仅因代码更新自动改写。
  - `sip-options-detect` 的 SIP 服务及产品指纹（包括 `gowvp`、`audiocodes-mediant`）优先采用结果元数据中的实际 `transport`，缺失时读取该模板 JSON 响应中的 `service: sip` 和 `transport`。不按 SIP 产品名称或默认端口猜测传输协议；同时带有 `tcp` / `udp` 标签且无实际传输证据时保留空值。同一服务在同一 IP 端口分别命中 TCP 和 UDP 时，两种观察结果在批量入库、缓存和目标完成后的存活同步中分别保留。
  - `ports[].port_created_at` 保留该 IP、端口和服务名首次写入的时间；当后续指纹确定此前空缺的 TCP/UDP 协议时，会将空协议记录合并到已确认协议记录，并保留较早的首次发现时间和已知版本。同一服务同时存在 TCP 与 UDP 时不推断空协议记录的归属。`ports[].last_alive_at` 在该组合实际被 HTTP 探测或指纹结果再次确认时更新。任务成功结束不再对端口表执行二次同步；关闭结果队列时尚未落库的实际指纹结果仍会按结果观察时间写入，不使用任务结束时间重写存活时间。
  - 扫描前 HTTP 探测完成后，已检查但未取得响应的 IP 端口，其已有 HTTP 服务记录立即设为 `is_alive=false`。启用前置指纹识别或自动模板映射时，单个目标的指纹识别完成后，立即把该 IP 端口本次未识别到的旧服务设为 `is_alive=false`；已取得 HTTP 响应的端口保留 HTTP 服务存活。失活操作不改写两个时间字段，未启用这两类识别时不执行旧服务指纹失活检查。
  - SSH 指纹的 `ports[].app_version` 包含软件名称和版本，例如 `OpenSSH 7.4`、`WeOnlyDo 2.4.3`。
  - 指纹版本优先采用 `组件名:版本` 的显式归属，不会被后续的纯版本覆盖。只有一个组件时，合法的纯版本或 `version:版本` 按原有规则写入该组件；多个组件时，优先读取扫描结果 `info.metadata.product`，该字段缺失或为空字符串时使用模板详情中解析自 `metadata.product` 的 Product。product 必须为单一字符串，去除首尾空白并忽略大小写后与已有组件精确匹配，才能将合法的纯版本、通用版本字段或可规范化的版本横幅定向写入该组件；不推断别名、不新增组件、不复制版本给其他标签。同一结果包含多个不同的待归属版本时不通过 product 推断。提取器名称 `version` 不代表产品归属。
  - 例如命中 `apache`、`zookeeper` 两个组件，`metadata.product: zookeeper` 且提取结果为 `3.6.0` 时，仅 `zookeeper` 的 `app_version` 为 `3.6.0`。新建记录没有可归属版本时数据库保存 `NULL`、接口返回空字符串；再次扫描未取得版本时不覆盖原有已知版本。更新服务后需再次扫描才能补充版本，历史空版本不会自动回填。
  - `ports[].is_high_risk_port` 为可空布尔值；数据库值为 `NULL` 时接口返回 `null`，`false` 表示已确认非高危端口。
  - `vulnerability_count` 表示漏洞表中 `asset_host` 等于当前主机 `ip_address` 的记录数量，但不统计 `status` 为 `fixed`（已修复）、`false_positive`（误报）的漏洞；`ignored`（忽略）、`risk_ignored`（有风险暂时忽略）仍计入，与列表口径一致。
  - `risk_level` 表示过滤上述状态后的最高风险等级，按 `critical > high > medium > low` 取值；存在漏洞但没有可识别等级时返回 `unknown`，没有漏洞时返回 `info`。
  - 端口数组默认按 `is_alive` 倒序、`port_number` 升序和 ID 升序排序。
  - 主表和端口表中的可空字符串字段没有记录时返回空字符串；可空时间没有记录时返回 `null`。

- 错误码说明：
  - `40001`：`ip_address` 参数为空
  - `40401`：主机资产不存在
  - `50001`：获取主机资产详情失败

- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/host-assets/detail?ip_address=10.0.100.123"
```

## 36. 修改主机资产人工备注

- 请求方法和路径：`PATCH /api/v1/host-assets/manual-note`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `ip_address` | `string` | 是 | 主机资产 IP 地址，需与 `manscan_asset_host.ip_address` 完全一致，例如 `10.0.100.123` |
| `asset_address` | `string` | 否 | `ip_address` 的兼容别名；当 `ip_address` 为空时生效 |
| `manual_note` | `string` | 否 | 人工备注，服务端会去除首尾空白，最多 5000 个字符；传空字符串或仅空白字符串表示清空备注 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "ip_address": "10.0.100.123",
    "manual_note": "堡垒机入口"
  }
}
```

- 错误码说明：
  - `40001`：请求体格式错误、`ip_address` 为空、`ip_address` 不是合法 IP 地址或 `manual_note` 超过 5000 个字符
  - `40401`：主机资产不存在
  - `50001`：更新主机资产人工备注失败

- 使用示例：

```bash
curl -X PATCH "http://127.0.0.1:8686/api/v1/host-assets/manual-note" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ip_address":"10.0.100.123","manual_note":"堡垒机入口"}'
```

清空备注示例：

```bash
curl -X PATCH "http://127.0.0.1:8686/api/v1/host-assets/manual-note" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ip_address":"10.0.100.123","manual_note":""}'
```

## 37. 获取域名资产最新页面截图

- 请求方法和路径：`GET /api/v1/domain-assets/screenshots/latest`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `domain` | `string` | 是 | 域名资产地址，例如 `app.example.test:443`；兼容传入 `https://app.example.test`，会归一化为域名和端口；最多 2048 个字符且不能包含控制字符 |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 2,
    "domain": "app.example.test:443",
    "captured_date": "2026-10-15",
    "captured_at": "2026-10-15T10:15:00+08:00",
    "content_type": "image/png",
    "image_base64": "iVBORw0KGgoAAA..."
  }
}
```

- 说明：
  - 从 MySQL `manscan_asset_domain_screenshots` 查询，按归一化后的 `domain` 精确匹配；URL 输入提取主机和端口，HTTP/HTTPS 无显式端口时分别使用 80/443。
  - `captured_at` 为这张图片最近一次采集完成时间，采用 RFC3339 格式；`captured_date` 为该时间对应的 `YYYY-MM-DD`，兼容原调用方。同一域名再次采集到完全相同的 Base64 时，保留原 `id` 并更新时间。
  - 按 `captured_at DESC, id DESC` 选择最新截图；`id` 为唯一截图记录 ID，不包含文件名或本地路径。
  - `image_base64` 是不带 Data URL 前缀的标准 Base64；前端展示时可按 `data:<content_type>;base64,<image_base64>` 组装。
  - 入库前检查图片内容为 PNG、JPEG 或 WebP，单张原图最大 20 MiB；图片来自浏览器返回的内存字节。

- 错误码说明：
  - `40001`：`domain` 为空、超过长度限制或包含控制字符
  - `40401`：没有找到该域名资产的有效截图
  - `50001`：数据库读取失败、截图过大或图片类型不受支持

- 使用示例：

```bash
curl -G "http://127.0.0.1:8686/api/v1/domain-assets/screenshots/latest" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  --data-urlencode "domain=app.example.test:443"
```

## 38. 获取域名资产历史页面截图

- 请求方法和路径：`GET /api/v1/domain-assets/screenshots`

- 请求参数：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `domain` | `string` | 是 | 域名资产地址，匹配规则与最新截图接口一致 |
| `page` | `int` | 否 | 页码，最小为 `1`，默认 `1` |
| `page_size` | `int` | 否 | 每页截图数量，范围 `1-20`，默认 `10` |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 2,
    "totalPages": 1,
    "items": [
      {
        "id": 2,
        "domain": "app.example.test:443",
        "captured_date": "2026-10-15",
        "captured_at": "2026-10-15T10:15:00+08:00",
        "content_type": "image/png",
        "image_base64": "iVBORw0KGgoAAA..."
      },
      {
        "id": 1,
        "domain": "app.example.test:443",
        "captured_date": "2026-10-15",
        "captured_at": "2026-10-15T09:15:00+08:00",
        "content_type": "image/png",
        "image_base64": "iVBORw0KGgoBBB..."
      }
    ]
  }
}
```

- 说明：
  - 截图按 `captured_at` 倒序返回；采集时间相同时按记录 `id` 倒序返回。
  - 同一域名采集到相同 Base64 时不增加历史条数，只更新已有图片的 `captured_at`，因此旧 `id` 可能重新排到列表首位；`captured_date` 随时间更新。不同内容保留不同记录，旧版已存在的重复行不会自动清理。内部去重字段不包含在接口响应中。
  - 没有历史截图或页码超过总页数时返回成功响应，`items` 为空数组。
  - 每页图片原始内容总量最大为 64 MiB；超过限制时返回 `50001`，调用方可减小 `page_size` 后重试。
  - 每个 `items` 元素的字段及域名匹配规则与最新截图接口一致；先查询分页元信息并检查总大小，再读取 Base64 内容。

- 错误码说明：
  - `40001`：`domain` 非法，`page` 不是大于等于 `1` 的整数，或 `page_size` 不在 `1-20` 之间
  - `50001`：数据库读取失败、单张截图/当前分页图片总量过大，或图片类型不受支持

- 使用示例：

```bash
curl -G "http://127.0.0.1:8686/api/v1/domain-assets/screenshots" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  --data-urlencode "domain=app.example.test:443" \
  --data-urlencode "page=1" \
  --data-urlencode "page_size=10"
```

## 39. 第三方 API Key 配置

## 40. 定时任务

定时任务接口用于管理通用后台任务（例如同步数据或执行脚本）。当前已内置 `cve_file_names.sync` 处理器，用于从 GitHub `CVEProject/cvelistV5` 获取 CVE 文件名并原子替换 `data/tmp/cve_data/cves.txt`；`vulnx_vulnerability.sync` 处理器获取最新完整 CVE 列表并只查询数据库缺失编号的 ProjectDiscovery VulnX 详情，新增五张漏洞情报表；`chaitin_vulnerability.sync` 同步长亭全部漏洞（不限制 CVE），`aliyun_avd_vulnerability.sync` 同步阿里云高危列表全部漏洞（不限制 CVE）；`vulnerability_intelligence.incremental` 依次执行三个渠道并汇总进度。未配置 `api_key_id` 时按处理器使用 `GITHUB_TOKEN` 或 `PDCP_API_KEY`。创建未知类型仍可保存配置，但触发后会以“定时任务类型未注册”失败；后续注册同名 `JobHandler` 后即可执行。所有接口都需要登录，新增、编辑、删除和立即触发仅管理员可操作。

### 查询定时任务列表

- 请求方法和路径：`GET /api/v1/scheduled-jobs`
- 请求参数：`page`、`page_size`（可选，默认 1、10，`page_size` 最大 100）、`keyword`（可选，按名称、描述和类型模糊查询）。
- 响应格式：`data` 为分页对象，任务字段包括 `id`、`name`、`description`、`output_description`、`job_type`、`cron_expr`、`timezone`、`enabled`、`api_key_id`、`config_json`、`concurrency_policy`、`timeout_seconds`、`next_run_at`、`last_run_at`、`last_status` 和 `last_error`。`output_description` 是任务产出内容说明，未设置时为空字符串。
- `next_run_at` 按任务时区计算：服务启动注册任务、修改计划或启用任务时写入，每次自动触发时刷新为下一次计划时间，不等待任务执行完成；禁用任务时清空（响应省略该字段）。手动触发不改变定时计划。此规则同样适用于任务详情和编辑响应；前端需重新查询接口获取最新值。
- 错误码：`40101` 未登录；`40001` 分页参数不合法；`50001` 查询失败。
- 数据库升级：已有数据库需执行 `docs/SQL/alter_manscan_scheduled_jobs_add_output_description.sql`；新建数据库使用更新后的 `docs/SQL/create_manscan_scheduled_jobs.sql`。
- 使用示例：`curl -H 'Authorization: Bearer <access_token>' 'http://127.0.0.1:8686/api/v1/scheduled-jobs?page=1&page_size=20'`

### 新增定时任务

- 请求方法和路径：`POST /api/v1/scheduled-jobs`
- 请求参数：JSON body。必填 `name`、`job_type`、`cron_expr`、`config_json`；可选 `description`、`output_description`（任务产出内容描述，最长 512 字符，默认空字符串）、`timezone`（默认 `Asia/Shanghai`）、`enabled`（默认 true）、`api_key_id`、`concurrency_policy`（兼容保留 `forbid`/`allow`，默认 `forbid`；所有任务统一防止重复执行，`allow` 不再放开同一任务的并行执行）、`timeout_seconds`（整数，0-2592000 秒，最多 30 天，默认 0，0 表示不限制单次任务执行时长）。`config_json` 必须是合法 JSON，最大 1 MiB。Cron 使用 5 段格式（分钟、小时、日、月、星期）。
- 响应格式：HTTP 200，`data` 为新任务对象。
- 错误码：`40001` 参数、Cron、时区、并发策略或任务配置不合法；`40101` 未登录；`40301` 非管理员；`50001` 保存或注册失败。
- 使用示例：

```bash
curl -X POST -H 'Authorization: Bearer <access_token>' -H 'Content-Type: application/json' \
  -d '{"name":"数据同步","job_type":"example.sync","cron_expr":"*/5 * * * *","config_json":"{}","enabled":true}' \
  'http://127.0.0.1:8686/api/v1/scheduled-jobs'
```

### 获取、编辑和删除定时任务

- 请求方法和路径：`GET /api/v1/scheduled-jobs/:id`、`PUT /api/v1/scheduled-jobs/:id`、`DELETE /api/v1/scheduled-jobs/:id`。
- 路径参数：`id` 为正整数。
- 编辑请求：字段与新增相同，`enabled` 必填；`output_description` 可选，最长 512 字符；`timeout_seconds` 范围为 0-2592000 秒（最多 30 天），0 表示不限制单次任务执行时长；修改 Cron、时区或开关会立即重新注册或移除进程内调度。Cron 使用 5 段格式（分钟、小时、日、月、星期）。
- 响应格式：查询和编辑 HTTP 200，`data` 为任务对象；删除 HTTP 200，`data` 为 `{ "id": <id> }`。
- 错误码：`40001` 参数不合法；`40101` 未登录；`40301` 编辑/删除非管理员；`40401` 任务不存在；`50001` 数据库或调度注册失败。
- 使用示例：`curl -X PUT -H 'Authorization: Bearer <access_token>' -H 'Content-Type: application/json' -d '{"name":"数据同步","job_type":"example.sync","cron_expr":"*/10 * * * *","config_json":"{}","enabled":false}' 'http://127.0.0.1:8686/api/v1/scheduled-jobs/1'`

### 取消当前定时任务执行

- 请求方法和路径：`POST /api/v1/scheduled-jobs/:id/stop`。
- 请求参数：路径参数 `id`（整数，必填，必须为正整数）；请求体为空。仅管理员可调用。
- 行为：向该任务当前所有 queued/running 实例发送取消信号，退出后执行记录状态更新为 `cancelled`。保留任务配置、`enabled`、`next_run_at` 和 Cron 调度，后续仍按原计划自动触发；无需恢复操作。取消前已完成的业务操作不会回滚。
- 响应格式：HTTP 202，统一响应的 `data` 为 `{ "id": 1, "cancel_requested_runs": 1 }`。`cancel_requested_runs` 表示已发出取消请求的实例数量，没有执行实例时为 0；响应表示已接受取消请求，最终状态通过执行记录查询。处理器必须响应 `context.Context` 取消；不响应取消的外部操作无法被 Go 服务强制终止。
- 错误码：`40001` ID 不合法；`40101` 未登录；`40301` 非管理员；`40401` 任务不存在；`50001` 数据库或取消操作失败。
- 使用示例：`curl -X POST -H 'Authorization: Bearer <access_token>' 'http://127.0.0.1:8686/api/v1/scheduled-jobs/1/stop'`
- 原 `pause`、`resume` 接口已移除；任务启用/禁用仍通过编辑接口的 `enabled` 字段设置。

### 立即触发定时任务

- 请求方法和路径：`POST /api/v1/scheduled-jobs/:id/trigger`
- 请求参数：路径 `id`（正整数，必填）；可不传请求体，沿用任务保存的配置。可选 JSON body 的 `config_json`（string，最长 16384 字节，目前仅 `cvelist_components.sync` 支持）用于完整替换本次执行配置，未指定的配置项采用任务处理器默认值；不会合并或修改已保存的任务配置。请求体上限 32 KiB，拒绝未知字段和多段 JSON。仅管理员可调用。接口创建或复用执行记录；仅新创建的记录异步执行，不等待任务完成。
- 响应格式：HTTP 202，`data.run` 为新建或复用的执行记录。新建记录初始状态通常为 `queued`；所有任务无论配置 `forbid` 还是 `allow`，同一任务 ID 已有 `queued`/`running` 时直接返回该执行记录及其当前状态，不新增记录、不再次执行；结束后可手动触发重试。重复请求成功返回表示已复用当前执行，不表示启动了第二次执行；传入的本次配置不会改变已经运行的实例。
- 错误码：`40001` ID、执行配置不合法或该任务不支持本次配置覆盖；`40101` 未登录；`40301` 非管理员；`40401` 任务不存在；`50001` 读取、锁定或创建执行记录失败。
- 使用示例：`curl -X POST -H 'Authorization: Bearer <access_token>' 'http://127.0.0.1:8686/api/v1/scheduled-jobs/1/trigger'`

### 查询任务执行记录和进度

- 请求方法和路径：`GET /api/v1/scheduled-jobs/:id/runs`、`GET /api/v1/scheduled-job-runs/:run_id`。
- 请求参数：列表接口支持 `page`、`page_size`；详情接口使用正整数 `run_id`。
- 响应格式：执行记录包含 `status`（`queued`、`running`、`success`、`failed`、`timeout`、`skipped`、`cancelled`；`skipped` 兼容历史记录，重复触发不再生成该状态）、`progress_current`、`progress_total`、`progress_percent`、`progress_phase`、`progress_message`、`output_path`、时间字段、错误信息及预留的结果引用字段。`progress_total=0` 时百分比为空，表示任务尚未提供可计算总量。`output_path` 是相对于服务根目录的产出文件路径，没有产出时为空。
- 错误码：`40001` 参数不合法；`40101` 未登录；`40401` 任务或执行记录不存在；`50001` 查询失败。
- 使用示例：`curl -H 'Authorization: Bearer <access_token>' 'http://127.0.0.1:8686/api/v1/scheduled-jobs/1/runs?page=1&page_size=10'`
- 数据库升级：已有数据库需执行 `docs/SQL/alter_manscan_scheduled_job_runs_add_output_path.sql`；新建数据库使用更新后的 `docs/SQL/create_manscan_scheduled_job_runs.sql`。

### 下载定时任务产出

- 请求方法和路径：`GET /api/v1/scheduled-job-runs/:run_id/output`
- 请求参数：路径参数 `run_id` 为正整数；执行记录必须已经写入产出路径且对应文件仍存在。
- 响应格式：成功时直接返回产出文件内容，并通过 `Content-Disposition` 以原文件名下载；GitHub CVE 同步任务的文件名为 `cves.txt`，综合漏洞情报任务为 `incremental_outputs_<run_id>.zip`。
- 错误码：`40001` 执行记录 ID 不合法；`40101` 未登录；`40401` 执行记录或产出文件不存在；`50001` 下载失败。
- 使用示例：

```bash
curl -L -OJ \
  -H 'Authorization: Bearer <access_token>' \
  'http://127.0.0.1:8686/api/v1/scheduled-job-runs/12/output'
```

### 任务处理器扩展约定

所有内置和自定义任务统一防止重复执行：以任务 ID 为范围，排队或运行期间的定时及手动触发均复用已有记录，不新增 `skipped`。同一计划触发时间使用固定 `fire_key`，该轮已有记录时不再次执行，包括已成功、失败、超时或取消的情况；下一轮计划及任务结束后的手动重试仍正常执行。不同任务 ID 互不影响。数据库事务锁定任务行后检查并创建记录，覆盖连接同一 MySQL 数据库的多个服务实例。`concurrency_policy` 为兼容现有客户端保留接收和返回，但 `allow` 不再允许同一任务并行执行。无需新增字段或数据库升级；所有服务实例需更新至此版本。原增量任务的计划标识保持兼容，其他任务旧版本生成的随机 `fire_key` 不追溯改写，历史重复记录不清理。

服务启动时从数据库加载 `enabled=1` 的任务。业务代码通过 `JobHandlerRegistry.Register` 注册具体处理器；处理器实现 `Type`、`Validate` 和 `Execute`，在 `Execute` 中通过 `ProgressReporter.Report` 写入阶段、当前值、总量和说明。API Key 仅保存关联 ID，具体处理器按需通过现有 API Key 服务读取并解密，不在定时任务表中保存明文密钥。

需要发出外部请求的处理器必须复用服务启动时创建并注入的 `service.APIKeyRateLimiter`：配置 `api_key_id` 时，在每一次实际请求前调用 `Wait(ctx, apiKeyID)`，包括额外遍历、回退和重试请求。不得为单个任务或执行实例独立创建限流器，否则无法共享额度。限流配置读取失败时返回错误，不绕过限流发送请求。

### 内置任务：外网 EIP 禁扫名单同步

- 任务类型：`eip.scan_disabled.sync`，已接入通用定时任务及执行记录接口。
- 执行计划示例：每小时整点执行（`0 * * * *`，`Asia/Shanghai`），单次总超时 600 秒；通过通用定时任务接口创建并注册，可在任务管理中调整。
- 请求参数：沿用 `POST /api/v1/scheduled-jobs`、`PUT /api/v1/scheduled-jobs/:id`；`job_type=eip.scan_disabled.sync`，`config_json` 为字符串 `"{}"`。本任务执行时要求配置有效的正整数 `api_key_id`，对应 `manscan_third_party_api_keys.id`；其他参数类型和必填规则同通用接口。
- 平台配置：在服务端实际使用的本地 YAML 配置中设置 `eip.platform_url`，例如 `eip: {platform_url: "http://example.test:8080/"}`。填写目标平台根地址；程序自动拼接 `/vnetadmin/api/eip/instance/list`。只接受 HTTP(S) 根地址，不接受凭据、子路径、查询参数或片段。实际平台地址仅放在不提交的部署配置中；任务 JSON 和数据库记录不能重定向请求，HTTP 重定向不会被跟随。
- 凭据：每次执行直接使用定时任务自身的 `api_key_id`，按 `manscan_third_party_api_keys.id` 查询并通过现有服务解密 `encrypted_key`。不按 `platform_url` 搜索或自动选择其他密钥，也不使用 `MANSCAN_EIP_API_URL`、`MANSCAN_EIP_API_TOKEN`。每页请求使用同一个任务 `api_key_id` 参与共享限流。通过第三方 API Key 管理保存令牌本身（不含 `Bearer ` 前缀），不要向密文字段写入明文；令牌更新后下次执行自动生效。请求地址仍由本地 `eip.platform_url` 指定，修改该地址后需要重启。
- 密钥异常：任务未关联 `api_key_id`、ID 非正整数、对应记录不存在、空密钥或解密失败时，执行记录标记失败，不请求 EIP 接口、不修改禁扫配置，也不回退到其他密钥；平台地址未配置或非法同样会停止执行。
- 外部请求：使用 POST 与 `Content-Type: application/json`、`Authorization: Bearer <token>`；每页请求参数为 `{"pageNo":1,"pageSize":500,"order":"desc","orderBy":"createTime","region":["hb-fsg"]}`，`pageNo` 从 1 递增，按响应 `page.totalCount` 和实际 `page.pageSize` 查询全部分页。每次请求（含读取响应）超时 30 秒，响应体上限 8 MiB，单次最多处理 100000 条源记录；超过限制时失败并保留原数据。
- 完整性保护：仅接受 `success=true`、完整分页元数据及数组 `data`；每页条数必须与总量、实际页大小相符。总量或页大小变化、页码错位、重复记录 ID、重复分页、非法 IP、请求失败或取消均在写库前停止。IP 去重并规范化；不会因为数据库已有某页 IP 就提前结束。
- 写入规则：完整查询成功后，在一个事务内同步 `manscan_asset_config_centers`。`item_name` 为 `data[].eip`，`big_category=scanDisabled`、`small_category=外网EIP对外售卖`、`status=enabled`；新增记录不写 `description`，已有记录保留描述和 ID，并恢复指定大分类及启用状态。重复执行不会重复新增。
- 删除规则：只删除 `small_category=外网EIP对外售卖` 且 IP 不在本次完整查询结果中的记录，不附加大分类或状态条件。若接口明确成功返回 `data=[]` 且 `totalCount=0`，清空该小分类。其他小分类不删除、不修改。
- 唯一键冲突：若其他小分类已有同一 `(item_name, big_category)`，新增会触发数据库约束，本次整体回滚并报错，不覆盖其他小分类。需先确认冲突条目的归属，再重新触发。
- 响应格式：新增/编辑仍返回统一 `code/message/data`，任务字段同通用接口；执行记录使用 `fetching`、`syncing`、`finished` 进度阶段，完成说明包含去重 IP 数和新增、更新、删除条数，不产生下载文件。
- 错误说明：创建/编辑时的 JSON、配置校验和权限错误沿用通用定时任务接口错误码；外部请求或写库错误在异步执行记录中体现为 `failed` 和 `error_message`，总超时为 `timeout`，取消为 `cancelled`，不新增 HTTP 错误码。任何写库失败回滚整批数据；进度写入在事务提交后失败时，数据可能已成功同步，可安全重试。

创建示例（先配置平台根地址，并将示例中的 api_key_id=7 替换为实际关联的密钥记录 ID）：

~~~bash
curl -X POST 'http://127.0.0.1:8686/api/v1/scheduled-jobs' \
  -H 'Authorization: Bearer <access_token>' \
  -H 'Content-Type: application/json' \
  -d '{"name":"外网 EIP 禁扫名单同步","job_type":"eip.scan_disabled.sync","cron_expr":"0 * * * *","timezone":"Asia/Shanghai","enabled":true,"api_key_id":7,"config_json":"{}","concurrency_policy":"forbid","timeout_seconds":600}'
~~~


### 内置任务：CVE 文件名同步

- `job_type`：`cve_file_names.sync`
- 默认计划：`0 0 * * *`，时区 `Asia/Shanghai`，每天零点执行。
- `config_json`：可选 `{"ref":"main"}`，用于指定 GitHub 分支、标签或提交 SHA；为空时使用 `main`。
- 输出：成功获取完整列表后，使用临时文件原子替换 `data/tmp/cve_data/cves.txt`，失败时保留上一次成功文件。
- 获取方式：先读取仓库根目录定位 `cves` 的 SHA，再以 `recursive=1` 请求完整子树。仅当 GitHub 成功响应明确标记 `truncated=true` 时，丢弃该部分结果，读取当前目录的直接列表，将未处理子目录加入队列，再逐个尝试获取完整子树。成功且未截断的子树不会再请求其内部子目录；目录按 SHA 去重，CVE 编号去重排序。直接目录列表仍被截断时任务失败，保留旧文件。
- 请求恢复：GitHub Tree 单次请求超时为 200 秒（包含响应体读取）。网络超时、临时网络错误、响应体提前结束，或 HTTP/2 数据流被重置为 `CANCEL`、`REFUSED_STREAM`、`INTERNAL_ERROR` 时，同一请求最多尝试 3 次（含首次），重试前分别等待 1 秒、2 秒；每次尝试均参与 API Key 共享限流。HTTP/2 重试覆盖请求阶段及响应体读取阶段，进度消息显示具体流错误码；失败响应中的部分数据不用于更新 CVE 列表。其他 HTTP/2 错误码（如协议错误或 `ENHANCE_YOUR_CALM`）不触发此重试。重试耗尽后停止任务，不因网络失败拆分子目录。鉴权、HTTP 限流、其他 HTTP 错误、非截断类 JSON 格式错误和本地限流配置错误均停止任务。任务取消或总超时立即中止请求及退避等待。独立 VulnX 与综合增量任务获取 GitHub CVE 列表时复用此策略。
- 详细进度：复用执行记录的 `progress_phase`、`progress_message` 和 `progress_updated_at`。GitHub 阶段为 `github_waiting`（等待 API Key 额度）、`github_requesting`（请求及读取响应）、`github_retrying`（重试退避）、`github_listing`（已定位 CVE 目录）、`github_fallback`（GitHub 截断，改为直接目录列表）、`github_traversing`（当前目录单元已处理）和 `github_finished`（全部 CVE 列表获取完成，准备写文件）。说明明确区分“仅完成直接列表读取，子目录尚待处理”与“当前子树完整读取，无需再请求子目录”。包含当前位置、已处理目录单元数、排队目录数（不含当前目录）、已去重 CVE 数及实际请求次数；目录单元包含仓库根目录，重试及截断回退不会重复计数。
- 接收量及刷新：长请求和额度等待每 5 秒更新状态，请求说明包含尝试次数、耗时、本次已接收 KiB 及本次任务累计接收 KiB。接收量按解压后的响应体统计，累计量包括截断结果、失败请求已读部分和重试，不代表有效 CVE 数据量；本次接收量在每次请求开始时归零。重试说明包含原因和下次等待秒数。
- 进度口径：GitHub 获取期间 `progress_current` 为已处理目录单元数，`progress_total=0`，未知总量时不预估百分比；只从成功且未截断的响应收集 CVE。写文件阶段为 `writing`，当前值和总量切换为已写入/全部 CVE 数，并在说明中展示。最终任务完成阶段仍为 `finished`。独立 VulnX 任务沿用上述 GitHub 阶段；综合增量任务在阶段及说明前添加 `VulnX` 来源标识，当前值和总量保持原有三渠道加权口径，GitHub 获取时整体百分比不递增，读取状态持续刷新。进度上报失败会停止本次处理，不当作 GitHub 网络错误重试。
- 产出：成功执行后，在本次执行记录的 `output_path` 字段写入固定路径 `data/tmp/cve_data/cves.txt`，前端可使用“产出下载”按钮调用执行记录产出下载接口。
- 限流：当任务配置 `api_key_id` 且该 API Key 的 `rate_limit_per_minute=N` 大于 `0` 时，请求按至少 `60/N` 秒的间隔放行，不允许突发透支。同一服务进程内，相同 API Key ID 的所有任务及并发执行实例（包括自动和手动触发）共享额度，不同 API Key ID 相互独立；根目录、子树、截断回退及其重试均参与限流。未配置 API Key 或限流值为 `0` 时不启用服务端限流，但仍受 GitHub 自身限流策略约束。
- 配置变更与取消：每次请求以及等待唤醒后重新读取当前 API Key 限流值；已有等待在下一次检查时采用新值。等待计入任务的 `timeout_seconds`，支持取消和超时，等待期间取消不预占后续额度，获取列表失败时保留上一次成功文件。
- 共享范围：限流状态保存在当前服务进程内，重启后清空；多个服务进程或实例之间不共享额度。
- 初始化 SQL：`docs/SQL/insert_manscan_scheduled_job_cve_file_names.sql`，可重复执行，不会重复插入同一 `job_type`。

### 内置任务：CVE 受影响产品和版本同步

- `job_type`：`cvelist_components.sync`。建议计划 `0 3 * * *`，时区 `Asia/Shanghai`；`timeout_seconds: 0` 表示不限制整轮执行时间。通过 `config_json.source` 选择远程下载或使用已上传的本地 ZIP，默认远程。两种模式均只处理本地情报库需要的 CVE，不新增情报主表记录，也不逐个请求 raw JSON；耗时取决于压缩包传输、ZIP 解析和数据库写入。
- 范围：遍历情报主表中合法的 `CVE-YYYY-NNNN...` 编号，按编号去重；任一同编号记录的状态经去除首尾空白、忽略大小写后为 `rejected`，则排除整个编号。不按风险等级、POC、KEV 或模板筛选。CT/AVD 编号不通过描述猜测关联 CVE。
- 远程来源（`source=remote`）：请求 `https://api.github.com/repos/CVEProject/cvelistV5/releases/latest`，选择唯一的 `YYYY-MM-DD_all_CVEs_at_midnight.zip` 或 `.zip.zip` 全量资产；先通过资产 API 下载，失败后尝试该 Release 的官方浏览器下载链接。兼容直接包含 CVE JSON 的 ZIP 和单层嵌套 ZIP，不下载增量包，也不逐条回退 raw JSON。仅解析 CNA，JSON 支持格式 5.0、5.1、5.1.0、5.1.1、5.2、5.2.0。凭据通过任务顶层 `api_key_id`（可选 integer）关联已有 GitHub API Key；省略或为 null 时匿名访问，不使用 `GITHUB_TOKEN`，也不自动选择其他任务的 Key。关联 Key 的平台地址须为 HTTPS `github.com`、`www.github.com` 或 `api.github.com`（默认端口或 443）。仅向 GitHub API 发送 Bearer 凭据，浏览器下载链接和所有下载重定向不携带凭据；元数据请求不跟随重定向。配置不存在、平台错误、解密失败或 Key 为空时本次执行失败，不静默回退匿名。
- Key 限流：配置 `api_key_id` 后，每次元数据及资产 API 请求（含重试）同时遵守 `requests_per_second` 和该 Key 的共享 `rate_limit_per_minute`；与同进程其他任务共用额度。等待支持取消并上报进度；浏览器链接下载只受任务请求速率限制，本地 ZIP 处理不消耗 API Key 额度。
- 本地来源（`source=local`）：先通过 `POST /api/v1/scheduled-jobs/:id/archives` 上传 ZIP，上传成功后按固定文件名 `cvelist.zip` 处理，配置只需 `source=local`，不需要 `archive_id`。仅接受该任务上传的包，不接受服务器路径或 URL。执行时重新计算 SHA-256 并读取 ZIP 索引，完全跳过 GitHub API、下载、API Key 读取及限流等待，即使任务关联的 Key 不可用也不影响本地处理。文件缺失或损坏时报错，不回退联网。上传包支持直接包含 CVE JSON 的 ZIP（含仓库目录前缀）和单层嵌套 ZIP；不验证其来自官方，数据可信度由上传者负责。
- 数据时效：全量资产是该日期 UTC 午夜快照，即使挂在较新的小时 Release 下，也不包含该日所有小时增量。包内未收录的新 CVE 记为失败并保留原组件，下轮全量包补齐后重试。
- `config_json` 为 JSON 字符串；可用 `{}`，也可配置下表参数。未知参数或越界配置返回 `40001`。

| 参数 | 类型 | 必填 | 默认值 | 范围与说明 |
| --- | --- | --- | --- | --- |
| `source` | string | 否 | `remote` | `remote` 获取官方 Release；`local` 使用上传包 |
| `batch_size` | integer | 否 | 500 | 正整数，取消业务上限，需在服务端 Go int 可表示范围内；CVE 游标分页和断点保存批次，可设置 5000。本地和远程模式均适用；不是数据库事务合并写入数量 |
| `write_batch_size` | integer | 否 | 100 | 正整数，无业务上限，需在服务端 Go int 可表示范围内；每个数据库事务最多合并处理的 CVE 数量，本地和远程模式均适用。不是组件行数，也不控制写入并发；每 5 秒刷新或读取批次结束时可能提前提交不足一组的结果 |
| `concurrency` | integer | 否 | 4 | 正整数，取消业务上限，需在服务端 Go int 可表示范围内；单批并行读取和解析 ZIP 条目数。实际并发按 `min(concurrency, 本批有效待处理条目数)` 分配，解析结果队列最多缓冲 100 条，例如 `batch_size=500`、`concurrency=5000` 时最多并行 500 个条目；不控制数据库写入并发。本地和远程模式均适用 |
| `requests_per_second` | integer | 否 | 2 | 1–10，仅限制 Release 元数据和 ZIP 下载请求（含重试）；不限制本地 CVE 处理速度。兼容旧配置 |

- 产品筛选：`product` 缺失、null、空串、纯空白，或去除首尾空白后忽略大小写等于 `n/a`、`unknown` 时直接丢弃，不以 `packageName` 替代。上述条目统一计入 `empty_products`；成功重新同步对应 CVE 时，已有 `source=cvelist` 占位产品会按快照替换规则清理，其他来源不变。仅保留版本规则明确声明 `affected`（包括 changes 切换到 affected），或有效 `defaultStatus=affected` 的产品；仅 unknown/unaffected 或没有影响规则的产品不入库。明确受影响是 CNA 声明，不表示已经通过扫描验证。版本状态只针对对应范围；产品条目并不表示所有版本均受影响。
- 版本筛选：`versions[].version` 去除首尾空白后忽略大小写等于 `n/a` 或 `unknown` 时丢弃该版本条目；若过滤后没有剩余版本，则整个产品不入库，即使 `defaultStatus=affected` 也不能绕过。混合数据保留其余完整规则，再判断是否明确受影响；保留有效的 unaffected/unknown 例外及 RPM 修复边界。被整项排除的产品计入 `not_affected`。成功重新同步对应 CVE 时清理旧 cvelist 无效组件，不影响其他来源。本地和远程 ZIP 均适用。
- 版本保存：保留筛选后的 `versions`，`affected_raw.affected.versions` 同步使用筛选结果，包含 `version/status/versionType/lessThan/lessThanOrEqual/changes` 和不受影响例外。`default_status` 缺失时为 null，不默认 unaffected。格式错误、两个范围上限、缺少范围比较类型、重复 changes 点等使该 CVE 整体失败；semver 另检查倒置/空范围和切换点顺序。其他生态保持原规则，不做字符串版本比较。本任务不执行资产版本匹配。
- `affected_raw` 是 `{ "affected": <原产品条目>, "configurations": <CNA配置条件，可省略>, "cpeApplicability": <CNA适用条件，可省略> }`；保留平台、模块、包标识等限制。产品名去除首尾空白，厂商和产品最多 2048 字符，超限报错而非截断。字段不包含 `cve_updated_at`、`provider_updated_at`、`synced_at`。
- 写入：按 `write_batch_size` 合并 CVE 到独立事务，组内失败时回滚并二分拆组重试，只有仍失败的子组继续拆分到单个 CVE，组件 `source=cvelist`；相同 `component_key` 不更新、不重复插入，新 key 插入，旧 key 删除。key 是规范化 JSON 的 SHA-256，版本范围变化会替换行，内部组件 ID 不保证稳定。成功的空结果清理旧 cvelist 行；不修改 VulnX 组件及其类别、行业等字段。组件唯一键为 `(vulnerability_id, source, component_key)`。
- rejected：请求到编号一致的官方 REJECTED 记录后，将主表同编号记录标记 rejected，并在同一事务中清理其 cvelist 组件；保留其他来源组件。本地已 rejected 的编号直接跳过，不额外清理历史组件。
- 下载与校验：元数据请求超时 30 秒，单次 ZIP 下载超时 2 小时；每个下载来源最多尝试 3 次，重试间隔 1/2 秒，进度每 5 秒刷新。ZIP 最大 8 GiB，下载大小必须匹配 Release 元数据；上游提供 `sha256:` digest 时必须一致，同时保存本地 SHA-256。下载完成后原子替换缓存，失败清理临时文件。下载重定向仅允许 HTTPS GitHub 官方资产域名，不访问 JSON 内 URL。
- 本地读取：不将 CVE JSON 全部解压落盘，直接按编号读取 ZIP 条目；若外层包中只有一个内层 ZIP，则限量解压该 ZIP 到随机临时文件，处理结束后删除。最大 200 万 ZIP 条目，单个 CVE 解压后最大 16 MiB，检查重复编号、不安全路径及读取时的 CRC。缓存最多 8 GiB；嵌套格式需要额外最多 8 GiB 临时空间，更新下载期间旧缓存也会暂时保留。
- 异常：下载/校验/ZIP 索引失败时不开始本轮写库，保留已提交数据；包内缺失某个 CVE、CRC/JSON 错误、编号不匹配、不支持格式、解析或写库失败时保留该 CVE 原组件并记录失败，继续其他编号。没有逐条 HTTP 补偿；成功解析的空影响结果仍按前述规则清理旧组件。
- 远程压缩包校验与替换：远程模式每次执行查询最新 Release，并检查已有 ZIP 的大小和实际 SHA-256。与官方摘要一致则直接复用；上游未提供摘要时，仅在资产 ID、Release、文件名、大小一致且本地 SHA-256 与上次成功记录一致时复用。校验不一致、本地包缺失或无法确认一致时才下载新包。使用 `data/tmp/cvelist_components/job-<任务ID>.archive.zip` 固定路径，新包下载完整且大小、摘要校验通过后原子替换旧包，旧文件不再保留。下载失败或新包校验失败时保留旧包并报错，不回退用旧包继续同步。同一任务仅保留一个正式压缩包，下载期间旧包与临时新包短暂共存。
- 处理断点：`job-<任务ID>.checkpoint.json` 保存版本 4 断点及 Release、资产 ID、文件名、大小和 SHA-256；本地模式增加 `source=local`，文件名为 `cvelist.zip`，Release 和远程资产 ID 不适用。只有上轮未完成、且本次校验通过的 ZIP SHA-256 与上轮完全一致时才恢复处理游标；压缩包变化、旧版断点或上一轮完成时，重置游标进行全量检查，避免漏掉旧游标之前发生变化的 CVE。升级至版本 4 时旧版断点的游标及累计计数重置，重新全量核对并应用版本占位值过滤，避免遗漏旧游标之前的无效组件；已存在组件通过唯一键幂等比较，不重复插入。失败编号优先批量检查后重试。下载不支持字节级断点续传；强制终止进程遗留的 `.cvelist-download-*` / `.cvelist-inner-*` 临时文件可在确认任务停止后清理。
- 并发：同一进程的处理器互斥；MySQL 同一数据库使用连接级命名锁，防止不同任务 ID/不同服务实例同时执行组件同步。每组提交时批量锁定主表记录并检查 rejected。任务占用一条专用数据库连接，连接池须允许其他请求使用连接。
- 写库性能：移除解析前逐 CVE 查询；解析结果按最多 `write_batch_size` 个 CVE 一组（默认 100）、每 5 秒刷新时提交已就绪结果、或本批结束时提交尾组；单组实际数量不超过当前读取批次的有效待处理 CVE 数。每组在独立事务中批量读取主表状态及组件键，只查询比较所需字段；新增组件每条 INSERT 最多 100 行、删除每条语句最多 500 行，组内统一提交。事务失败时整组回滚，将失败组二分为两个子组依次独立提交；成功子组不再重试，失败子组继续二分，直到单个 CVE 仍失败时记录其错误并保留原数据。每个成功子组提交后立即更新计数和进度，拆分尝试不重复累计 CVE 处理数；进度提示显示上一组与本组 CVE 数量。取消任务或进度上报失败时停止后续拆分，已提交子组保留。拆分仅影响当前失败组，后续新组仍使用配置的 `write_batch_size`；其他来源组件不变。`batch_size` 仍控制读取和断点批次，写入无需等整批解析完成。
- 进度与计数：`querying` 表示读取下一批编号，`writing` 表示提交数据库；查询和写库期间每 5 秒刷新等待时间，提交成功才推进相关 CVE 进度。新增数核对 SQL 实际影响行数，并仅在事务提交成功后累加；展示为“本轮累计已提交新增组件”，版本 4 断点续跑仍累计本轮已提交数，不代表本次运行新增数，也不代表组件表当前总行数。
- 结果：完成后保存 `data/tmp/cvelist_components/run-<执行ID>.json`，包含计数和失败编号/原因，可从执行记录产出下载。统计处理次数、新增、删除、无变化、rejected、空产品、无明确影响、无效编号和失败数；重试会计入处理次数。ZIP 下载、校验和索引阶段 `progress_total=0`，不预估耗时百分比。进入同步阶段前按情报库去重 CVE、排除 rejected 后统计总量；`progress_current`/`progress_total` 表示总体已处理/总数，前端进度条据此显示百分比，阶段说明同时展示总体进度与当前批次进度。断点续跑保留游标前已处理进度，待重试失败项重新计入待处理且不重复计数；成功、失败及跳过均推进处理进度，100% 不代表全部同步成功。总量以同步开始时查询结果为基准，运行期间数据变化时在结束处校正；无候选记录显示“无待处理记录”。结果文件同步包含 `progress_current` 和 `progress_total`。正常完成遍历后，本次执行只要至少一个 CVE 成功处理，执行状态即为 `success`，即使仍有失败项；最终进度提示“任务部分成功”，失败数量和 `failures` 明细继续保留，下次优先重试。成功处理包括事务成功提交的新增、删除、无变化、空影响结果和 rejected 处理，不要求新增组件；资格变化导致的跳过不算成功。成功判定仅统计本次执行，不使用断点中的历史累计数。有失败项且本次没有成功处理的 CVE 时为 `failed`；无待处理且无失败项时为 `success`。下载、读取主表、保存断点/产出等任务级错误仍返回失败，取消和超时沿用原状态；已提交数据不回滚。不增加 HTTP 错误码。
- SQL：已有库先执行 `docs/SQL/alter_manscan_vulnerability_intelligence_components_cvelist.sql`；新库使用更新后的组件、漏洞主表建表 SQL。升级后可通过下述 API 创建任务，或在服务启动前执行 `docs/SQL/insert_manscan_scheduled_job_cvelist_components.sql`。SQL 不由服务自动执行。
- 创建请求：`POST /api/v1/scheduled-jobs`，需要管理员登录。下面 `api_key_id: 12` 为示例，请替换为已配置的 GitHub Key ID；已有任务可通过 `PUT /api/v1/scheduled-jobs/:id` 更新该关联。响应为统一 `{code,message,data}`，`data` 为任务对象；立即触发仍使用 `POST /api/v1/scheduled-jobs/:id/trigger`，返回 HTTP 202 和 `data.run`。沿用定时任务错误码 `40001/40101/40301/40401/50001`，含义见本节通用接口。

```json
{
  "name": "CVE受影响产品版本同步",
  "job_type": "cvelist_components.sync",
  "api_key_id": 12,
  "cron_expr": "0 3 * * *",
  "timezone": "Asia/Shanghai",
  "enabled": true,
  "concurrency_policy": "forbid",
  "timeout_seconds": 0,
  "config_json": "{\"batch_size\":500,\"concurrency\":4,\"requests_per_second\":2}"
}
```

本地处理时可在任务执行参数中配置以下示例，将事务上限提高到 500 个 CVE：

```json
{"source":"local","batch_size":10000,"concurrency":64,"write_batch_size":500,"requests_per_second":2}
```

`batch_size` 控制读取和断点批次，`write_batch_size` 控制事务分组。增大事务组可能减少提交次数，也会增加事务占用和失败重试成本，不保证越大越快；单条 INSERT 仍最多写入 100 行组件。同一 CVE 可能对应多个组件行。

### 上传 CVE 离线 ZIP

- 请求方法和路径：`POST /api/v1/scheduled-jobs/:id/archives`。需要登录且为管理员；仅支持 `cvelist_components.sync` 任务。
- 请求参数：路径 `id`（integer，必填，正整数）；`multipart/form-data` 的第一个字段必须是 `file`（file，必填），文件名以 `.zip` 结尾，包含 `.zip.zip`。服务端流式接收，单文件最大 8 GiB，请求体最大 8 GiB + 1 MiB；反向代理也需允许对应上传体积和耗时。
- 校验：上传完成后检查 ZIP 索引、CVE 文件名、重复编号及不安全路径，支持一层嵌套，条目数最多 200 万、内层 ZIP 最大 8 GiB。成功仅表示包结构可读取，不表示所有 CVE JSON 均有效；执行时逐条校验 CRC、16 MiB 解压大小上限、JSON 和影响规则。失败上传清理临时文件，不影响已有包或组件。
- 响应格式：HTTP 200，统一 `{code,message,data}`；`data.file_name` 固定为 `cvelist.zip`，`size` 为上传字节数，`sha256` 为整个 ZIP 的摘要，`cve_count` 为索引中的 CVE 数量。上传不自动执行、不写组件表。
- 存储：`data/tmp/cvelist_components/uploads/job-<任务ID>/cvelist.zip`。上传完成并通过校验后原子替换旧包，无额外确认步骤；失败保留旧包，不覆盖远程缓存。运行时固定使用开始处理时的文件快照，避免新上传改变正在执行的内容；结束后清理快照。上传接口和任务执行进程须共享该目录，客户端文件名不用于存储路径。
- 错误码：`40001` ID、表单、扩展名、大小或 ZIP 结构不合法，或任务不支持上传；`40101` 未登录；`40301` 非管理员；`40401` 任务不存在；`50001` 存储、数据库或其他内部错误。执行阶段本地包不可用等错误写入执行记录，执行状态为 `failed`。
- 响应示例：

```json
{"code":0,"message":"success","data":{"file_name":"cvelist.zip","size":123456,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cve_count":100}}
```

- 上传示例：

```bash
curl -X POST -H 'Authorization: Bearer <access_token>' \
  -F 'file=@/path/to/cvelist.zip' \
  'http://127.0.0.1:8686/api/v1/scheduled-jobs/7/archives'
```

- 仅本次执行使用已上传的本地 ZIP：

```bash
curl -X POST -H 'Authorization: Bearer <access_token>' -H 'Content-Type: application/json' \
  -d '{"config_json":"{\"source\":\"local\",\"batch_size\":500,\"concurrency\":4,\"requests_per_second\":2}"}' \
  'http://127.0.0.1:8686/api/v1/scheduled-jobs/7/trigger'
```

- 仅本次执行改用远程下载：触发请求体为 `{"config_json":"{\"source\":\"remote\",\"batch_size\":500,\"concurrency\":4,\"requests_per_second\":2}"}`。不传请求体则使用任务保存的配置。要让后续 Cron 也使用本地包，通过已有 `PUT /api/v1/scheduled-jobs/:id` 保存包含 `source=local` 的 `config_json`（同时按编辑接口要求提交其他字段）。
- 两种模式均支持 `batch_size`、`write_batch_size`、`concurrency`、`requests_per_second`，省略时分别使用 500、100、4、2；本地模式不发网络请求，`requests_per_second` 不影响本地处理。
- 两种模式沿用相同的产品筛选、事务替换、rejected 排除、失败保留和断点规则。切换不同 SHA-256 的包会重置游标重新检查；本地包缺少数据库中的某 CVE 时，该编号记录失败并保留原组件，其他编号继续处理。

### 内置任务：VulnX 新增漏洞更新

- `job_type`：`vulnx_vulnerability.sync`
- 默认计划建议：`0 30 * * *`，时区 `Asia/Shanghai`，每天凌晨 00:30 执行；该任务会自行刷新 CVE 列表。
- 初始化 SQL：`docs/SQL/insert_manscan_scheduled_job_vulnx_vulnerability_sync.sql`，默认启用并使用环境变量 API Key；可在定时任务管理中关联 `api_key_id` 以启用按 Key 限流。脚本按 `job_type` 判断，可重复执行。
- `config_json`：使用 `{}`；每次执行都从 GitHub `CVEProject/cvelistV5` 获取完整 CVE 列表，并原子更新服务根目录下 `data/tmp/cve_data/cves.txt`。列表完成后分批检查数据库中 `source=vulnx` 的现有编号，只对数据库缺失的 CVE 调用详情 API。已有 CVE 不重复请求或覆盖。执行时需要存在 `cve_file_names.sync` 任务，以读取其 GitHub Key 配置。
- API Key：VulnX 详情 API 使用本任务配置的 `api_key_id`，从第三方 API Key 服务读取并解密，按每次请求发送 `X-Api-Key`；未配置时读取环境变量 `PDCP_API_KEY`。GitHub 全量 CVE 列表请求使用“全量 CVE 列表获取”（`cve_file_names.sync`）任务配置的 `api_key_id`，并应用对应 Key 的共享限流；未配置时读取环境变量 `GITHUB_TOKEN`。
- 并发与限流：每次最多并行处理 8 个 CVE；配置 `api_key_id` 后，每次 CVE 请求（包括重试）都复用服务启动时创建的共享限流器，按该 Key 的 `rate_limit_per_minute` 放行。同一 Key 的任务和并发执行共享额度，限流等待支持取消和超时。使用 `PDCP_API_KEY` 环境变量时没有服务端配置的限额，也不启用服务端限流，仍受 ProjectDiscovery API 自身限流约束。
- 更新范围：每个 CVE 查询 `https://api.projectdiscovery.io/v2/vulnerability/{CVE}`，在一个数据库事务中按 CVE 替换以下五张表的完整快照：
  - `manscan_vulnerability_intelligence_records`：`data` 中漏洞画像、时间、CVSS、CWE、EPSS、暴露主机数、HackerOne、POC、产品、厂商、修复、严重性、状态、漏洞类型和影响字段。
  - `manscan_vulnerability_intelligence_components`：`affected_products[]` 的 CPE、类别、部署方式、行业、产品、摘要和厂商；仅替换 `source=vulnx` 的组件，保留 cvelist 的产品版本规则。
  - `manscan_vulnerability_intelligence_articles`：`citations[]` 的添加时间、来源和 URL。
  - `manscan_vulnerability_intelligence_pocs`：`pocs[]` 的添加时间、来源和 URL。
  - `manscan_vulnerability_intelligence_shodan_exposures`：`exposure.values[]` 的产品 ID、暴露主机数和 Shodan 查询语句。
- 结果分类与计数：VulnX 详情 API 明确返回 HTTP `404` 时，计为“VulnX 未收录”，当前运行不再重试、不写库，也不写入失败产物；下次运行仍按数据库缺失编号重新查询。其他非成功 HTTP 状态（包括 `401`、`403`、`429`、`5xx`）、网络错误、无效 JSON、成功响应缺少漏洞编号或写库失败均计入可重试错误，不能视为未收录。完成提示使用 `请求失败 N 次，VulnX 未收录 M 次`，两个计数均按去重 CVE 的最终结果计数，每个 CVE 至多计一次；“请求失败”包含查询、解析和写库失败，不累加中间重试次数，重试成功不计失败。
- 失败策略：单个 CVE 查询、解析或写库失败后最多尝试 3 次（首次请求 + 2 次重试），然后继续处理剩余 CVE；仍失败的 CVE 的编号写入服务根目录下 `data/tmp/cve_data/vulnXerror.txt`，具体错误写入 `data/tmp/cve_data/vulnXerrorDetail.log`，两个文件每次运行开始时清空。首轮全部处理后，再对失败清单中的 CVE 各补偿重试最多 3 次；成功写入数据库或明确返回 `404` 的编号会从失败清单和详情日志移除，其中 `404` 改计为未收录；仍失败的编号及最后一次错误详情保留。最终清单打包为 `data/tmp/cve_data/vulnXerror.zip`，只包含最终请求失败项，可通过执行记录的产出下载接口下载。任务进度按处理与补偿重试阶段推进；独立任务在补偿重试后仍有失败项时标记 `failed`，错误信息包含首个失败 CVE，仅存在未收录项时仍成功。取消或超时会立即停止后续请求。

### 内置任务：长亭漏洞情报全量同步

- `job_type`：`chaitin_vulnerability.sync`
- 默认计划建议：`0 30 * * *`，时区 `Asia/Shanghai`。
- 初始化 SQL：`docs/SQL/insert_manscan_scheduled_job_chaitin_vulnerability_sync.sql`，按 `job_type` 判断，可重复执行。
- 抓取流程：顺序请求 `https://stack.chaitin.com/api/v2/vuln/list/`，使用 `limit=15` 与 `offset=0,15,30...` 全量分页；同步全部记录，不按 `cve_id` 筛选；无论是否有关联 CVE，均以 `ct_id` 作为漏洞编号。独立全量任务不会因任意页编号全部已存在而提前停止。
- 数据库映射：在事务中按 `source=chaitin` 与 `ct_id` 更新或新增 `manscan_vulnerability_intelligence_records`，并幂等写入 `references` 到 `manscan_vulnerability_intelligence_articles`。
- records 根据 `cve_id` 分类：包含 CVE 编号时写入 `category=cve`（与 VulnX 一致），缺失、空白或“暂无”等无 CVE 编号的值写入 `category=non-cve`；仍以 CT 编号作为漏洞编号，写入标题、描述、影响、解决建议、严重性、披露时间和更新时间；`vulnerability_type`、`is_patch_available`、`cvss_metrics`、`cvss_score` 不写入。articles 的 `source` 固定为 `chaitin`，`added_at` 不写入。
- 不写入 `manscan_vulnerability_intelligence_pocs`、`manscan_vulnerability_intelligence_components` 和 `manscan_vulnerability_intelligence_shodan_exposures`。
- 分类规则同样适用于综合任务中实际同步到的记录。历史分类需重新执行独立全量同步更新，部署不会自动回填整库。

### 内置任务：阿里云高危漏洞情报全量同步

- `job_type`：`aliyun_avd_vulnerability.sync`
- 默认计划：`0 30 * * *`，时区 `Asia/Shanghai`；初始化 SQL 默认启用，可在任务管理页面调整。
- 初始化 SQL：`docs/SQL/insert_manscan_scheduled_job_aliyun_avd_no_cve_sync.sql`，按 `job_type` 判断，可重复执行。
- `config_json`：可选 `{"request_delay_ms":250,"max_pages":0}`；请求间隔范围 0-60000 毫秒（0 使用 250 毫秒默认值），最大列表页数范围 0-10000（0 使用 10000 页上限）。
- 抓取流程：顺序请求阿里云 `/high-risk/list?page=N`，解析 AVD 编号、标题、类型、披露时间及状态，对所有有效 AVD 编号请求详情页，不按列表状态、标题或详情中的 CVE 筛选；详情中的 CVE 作为采集信息保留，漏洞编号始终使用 AVD 编号。同次采集按 AVD 编号去重，列表结束时停止。列表与详情均限制为 HTTPS 固定主机 `avd.aliyun.com`，响应体最大 16 MiB，具备请求超时、退避重试、Cookie Jar，并执行页面 WAF 校验脚本以取得校验后的 URL。进度在抓取阶段按“已处理列表页/最大列表页数”逐页推送，抓取完成后切换为详情数据库同步、产物写入和完成阶段提示。
- 执行记录中，首页没有有效条目、返回访问验证页或列表结构无法识别时，任务状态为 `failed`，具体原因见 `error_message`。列表页或详情页要求滑块验证时，本次阿里云同步立即停止，保留原有数据和上次产物。只有读取过有效列表后，后续空表才表示分页结束。
- 详情产物：包含 AVD/CVE 编号、标题、严重等级、利用情况、补丁情况、披露时间、描述、解决建议、参考 URL 数组、阿里云评分、评分拆分指标、CWE、受影响软件、阿里云安全产品覆盖、列表元数据、来源 URL 和抓取时间。源页面未提供的字段为空或缺省，不从描述推断填充。
- 输出：为兼容既有下载及综合任务打包，继续原子写入 `data/tmp/aliyun_avd/no_cve_vulnerabilities.json`，实际包含有 CVE 和无 CVE 的记录；JSON 历史字段 `no_cve_candidate_count` 现统计全部去重后的 AVD 候选数量。执行记录登记产物路径，可通过定时任务产出下载接口获取。存在部分详情失败时保留成功记录和错误摘要，任务状态标记失败。
- 数据库映射：在一个事务中按 `source=avd` 与 AVD 编号更新或新增 `manscan_vulnerability_intelligence_records`，并按漏洞编号和 URL 幂等写入参考链接到 `manscan_vulnerability_intelligence_articles`。records 根据详情中的 CVE 分类：包含 CVE 编号时写入 `category=cve`（与 VulnX 一致），无 CVE 编号时写入 `category=non-cve`；仍以 AVD 编号作为漏洞编号，写入标题、描述、解决建议、阿里云评分、披露时间到 `created_at`，severity 转为 `critical`/`high`/`medium`/`low`/`none`，`is_poc` 在利用情况或 EXP 成熟度为“EXP 已公开”或“POC 已公开”时为 1；`vulnerability_impact` 不写，`updated_at` 不由任务写入。articles 的 `source` 固定为 `avd`，`url` 为参考链接，`added_at` 不由任务写入。已有记录更新时保留现有 `updated_at`、`vulnerability_impact`；新增时间列由数据库默认值生成。
- 不写入 `manscan_vulnerability_intelligence_components`、`manscan_vulnerability_intelligence_pocs` 和 `manscan_vulnerability_intelligence_shodan_exposures`。
- 分类规则同样适用于综合任务中实际同步到的记录。历史分类需重新执行独立全量同步更新；综合任务可能提前停止并跳过已有详情，不能保证纠正全部历史记录。
- 数据库升级：已有数据库执行 `docs/SQL/alter_manscan_vulnerability_intelligence_avd_timestamp_defaults.sql`，以便 records.`updated_at` 和 articles.`added_at` 在任务省略这些字段时由数据库默认生成。

### 内置任务：漏洞情报增量更新（三渠道）

- 重复触发限制：遵守所有定时任务统一的重复执行保护，详见上文“任务处理器扩展约定”中的规则。

- `job_type`：`vulnerability_intelligence.incremental`
- 初始化 SQL：`docs/SQL/insert_manscan_scheduled_job_vulnerability_incremental.sql`，默认每天 02:00 执行，按 `job_type` 判断后可重复执行。默认超时 21600 秒；任务顺序执行三个渠道。
- 渠道失败隔离：长亭、阿里云、VulnX 顺序执行，某个渠道失败后记录 `<来源>.failed` 进度并继续下一个渠道；最后统一汇总渠道、产物和预警补偿推送的错误，存在整体错误时执行记录为 `failed`，进度阶段为 `finished_with_errors`，说明列出各渠道结果并保留已成功推送数量。进度 100% 表示渠道已尝试结束，不代表全部成功。已成功入库及推送的数据不回滚。任务取消、总超时、共享预警配置初始化失败或进度持久化不可用仍会提前结束。
- 执行顺序：长亭全部漏洞列表、阿里云高危列表全部漏洞及详情、VulnX 前一小时的 UTC CVE Release 增量及缺失项详情；若本次是该综合任务配置时区下的 00:00 定时执行，则 VulnX 改为获取完整 CVE 列表。综合任务中，长亭和阿里云逐页检查当前页编号是否全部已存在，而非仅检查第一页。长亭在每页入库前按 `source=chaitin + ct_id` 判断；若全部已存在，更新完当前页后停止请求后续列表页，此判断不受 `cve_id` 影响。阿里云在每页详情请求前按 `source=avd + AVD 编号` 判断，不限制 CVE；全部已存在时跳过当前页全部详情请求并停止后续列表页。当前页仍有新编号则继续分页。阿里云首页为空或遇到访问验证时，该渠道标记失败，继续执行后续渠道，本次不生成汇总文件。首页条目均已入库时仍按成功处理。编号缺失不作为“整页已存在”的依据。例：第 1 页有新编号、第 2 页全部已存在，则第 2 页停止，不再读取第 3 页。进度说明显示实际停止页码。该提前停止逻辑仅用于综合任务，不影响独立的长亭、阿里云全量同步任务。各来源任务分别报告阶段、当前值、总量和说明，综合任务进度按渠道阶段推进；每个数据源无论成功或失败都继续下一个，并保留失败渠道及原因。
- 长亭与阿里云：按各自来源和漏洞编号匹配现有记录；新编号插入，字段有变化时更新映射字段，参考链接按来源同步差异。其他来源和关联表不受影响。
- VulnX：综合增量任务根据计划触发时间和任务时区，换算到 UTC 后读取前一小时对应的 `cve_YYYY-MM-DD_HH00Z` Release 小时增量 ZIP，从 `deltaCves/` 文件名提取 CVE 编号。增量 ZIP 优先通过对应附件的 GitHub 官方资产 API 下载（`Accept: application/octet-stream`）；API 下载或 ZIP 解析失败后，回退到该附件的 `browser_download_url`。两条路径分别沿用临时网络错误最多尝试 3 次的策略；任务取消、任务上下文超时或进度上报失败时直接停止。两条路径均失败时保留各自错误原因；任务进度显示当前下载方式和回退提示。小时 ZIP 是相对当日 UTC baseline 的累计增量。比如 `Asia/Shanghai` 任务在 2026-11-26 15:00 执行时，读取 `cve_2026-11-26_0600Z` Release；本地日期与 UTC 日期不同时，Release 日期按换算后的 UTC 时间确定。每天本地 00:00 的计划执行仍读取 GitHub 完整 CVE 列表，重新建立全量编号基准。Release 不存在、ZIP 下载失败或解析失败时，本次 VulnX 渠道失败并保留上一次成功的 `cves.txt`。独立 VulnX 任务仍读取完整 CVE 列表。获取编号后，按 1000 个编号一批检查 `source=vulnx`；只对数据库中不存在的编号请求详情并新增完整情报快照，已有 CVE 不进行重复 API 请求。
- API Key：综合任务和独立 VulnX 任务均从数据库读取 `cve_file_names.sync`（“全量 CVE 列表获取”）的 `api_key_id` 用于 GitHub 列表请求，从 `vulnx_vulnerability.sync`（“全量 VulnX 漏洞更新（长耗时）”）读取 `api_key_id` 用于 VulnX 详情请求。两种请求分别使用对应 Key 的共享限流；综合任务自身的 `api_key_id` 不参与这两种请求。综合任务进入 VulnX 阶段时才读取这两项配置；缺失或读取失败记为 VulnX 渠道失败，不影响长亭和阿里云执行。独立 VulnX 任务仍直接失败。列表任务未绑定 Key 时 GitHub 请求回退到 `GITHUB_TOKEN`，VulnX 任务未绑定 Key 时详情请求回退到 `PDCP_API_KEY`。
- 下载产出：本次阿里云和 VulnX 渠道均完成后（允许 VulnX 单个 CVE 部分失败），将阿里云 `no_cve_vulnerabilities.json` 与 VulnX 的 `vulnXerror.zip` 放入按执行记录 ID 命名的 `data/tmp/vulnerability_intelligence/incremental_outputs_<run_id>.zip`，并登记为本次执行的 `output_path`。在执行记录的“下载产出”按钮或 `GET /api/v1/scheduled-job-runs/:run_id/output` 下载。VulnX 压缩包包含 `vulnXerror.txt` 和 `vulnXerrorDetail.log`，仅保留最终请求失败的 CVE 编号及最后一次错误，不包含未收录的 CVE 或未收录次数；无请求失败时两个文件为空。长亭和 VulnX 正常同步结果写入数据库。阿里云或 VulnX 渠道整体失败时不生成本次汇总 ZIP，避免打包固定路径上残留的历史文件；仅长亭失败而另外两个渠道完成时仍生成产出，可通过原下载接口获取。旧执行记录不会补生成汇总 ZIP。
- 入库数量：综合任务的 `progress_message` 追加 `本次新增入库情报 N 条`，汇总长亭、阿里云和 VulnX 在本次运行中新建且事务提交成功的情报主记录，按 `source + vulnerability_id` 去重；同一编号来自不同来源分别计数，不累计关联表行数。已有记录更新、重复重试、获取失败、VulnX 未收录和事务失败不计入；不满足预警条件或推送失败但已入库的新增记录仍计入。成功及部分渠道失败的完成提示均保留数量，每次运行从 0 开始，历史执行记录不补算。示例：`三个渠道漏洞情报增量更新完成，请求失败 0 次，VulnX 未收录 0 次；本次新增入库情报 3 条；本次已成功推送到处理接口 0 条`。
- 部分失败状态：综合任务中单个 CVE 经重试后仍查询、解析或写库失败时，将编号和错误写入 VulnX 失败清单并继续处理其他 CVE；VulnX 明确返回 `404` 只计为未收录，不计请求失败，不继续重试。只要三个渠道整体流程及汇总产物生成成功，综合任务仍标记成功，进度消息分别展示 `请求失败 N 次，VulnX 未收录 M 次`（按去重 CVE 最终结果计数，不累加重试次数），有请求失败时追加产出文件提示。例如：`三个渠道漏洞情报增量更新完成，请求失败 2 次，VulnX 未收录 45 次，请求失败详情见产出文件；本次新增入库情报 3 条；本次已成功推送到处理接口 0 条`。来源列表获取、数据库查询和渠道处理器缺失等错误只结束当前渠道，后续渠道继续执行。三渠道结束后仍尝试预警补偿推送，产物生成失败也不跳过补偿；最终存在整体错误时任务标记失败并汇总所有错误，VulnX 已完成时仍保留两项计数。任务取消或总超时立即停止后续渠道。独立 `vulnx_vulnerability.sync` 任务保持“存在单个请求失败 CVE 即标记失败”的行为，仅存在未收录项时成功。旧执行记录与已生成产物不回写。

综合增量任务还会自动推送新增漏洞预警（独立全量同步任务不触发推送）：

- 推送进度：综合增量任务的 `progress_message` 在采集、GitHub 列表获取、补偿推送和完成阶段均追加 `本次已成功推送到处理接口 N 条`，并在接收端每次确认成功后立即刷新，保留当前阶段、原有进度数值及百分比口径。仅 HTTP `200` 或 `202` 且响应 `resultCode` 与状态码一致时计数；表示接口已确认接收，不表示下游处理已完成。计数按本次运行的 `source + vulnerability_id` 去重，包含本次补偿成功的历史待推送记录，失败、超时、无效响应不计数；本地待推送文件清理失败不撤销已确认数量，同次重试确认不重复累计。每次运行从 0 开始，不是系统历史总量；已保存的进度文本可在执行记录中查看，旧执行记录不补算。复用现有进度响应字段，无新增请求参数；说明超长时截断前部业务说明以保留计数。进度写入失败会使任务报错，但不会因此保留已成功接收且本地清理成功的待推送记录。
- 触发条件：以 `source + vulnerability_id` 判断是否新增。长亭（`chaitin`）和阿里云（`avd`）新增记录均推送；VulnX（`vulnx`）新增记录仅在 `severity` 为 `high` 或 `critical`，且 `is_kev`、`is_poc`、`is_vkev` 任一为 `true` 时推送。已有记录的字段更新不触发推送；与详情接口一致，`rejected` 记录不推送。长亭新增记录不受 `cve_id` 限制，均以 `ct_id` 推送；阿里云高危列表新增记录同样不限制 CVE，均以 AVD 编号推送。
- 配置：从 API key 管理表中查找描述为 `推送漏洞预警` 的唯一记录（忽略首尾空格及英文字母大小写）。使用该记录的解密 Key 发送 `Authorization: Bearer <key>`，并使用其共享请求限流；综合任务的 `api_key_id` 不用于推送。配置缺失、重复、密钥不可用或平台 URL 无效时，在采集前将任务标记失败。
- 接收地址：使用该记录的“平台 URL”作为基地址，追加 `/v1/alerts`；已包含该路径时不重复追加。允许内网 HTTP(S) 平台，不跟随重定向。示例：`http://intel.internal:8080` 对应 `http://intel.internal:8080/v1/alerts`。
- 请求：`POST /v1/alerts`，`Content-Type: application/json`。唯一顶层字段为 `data`，其内容直接复用 `GET /api/v1/vulnerability-intelligence-records/:vulnerability_id` 的详情数据，包含 `records`、`articles`、`components`、`pocs`、`shodan_exposures` 五个数组；无关联数据时数组为 `[]`，记录可空字段保持 `null`。不发送 ManScan 的 `code`、`message` 响应外壳；`vuln_status` 随详情发送，由接收端按协议丢弃。单个漏洞一条请求，不截断详情；超过接收端默认 256 KiB 上限时保留待处理并报告失败。
- 响应与失败处理：HTTP `202`（入队）或 `200`（重复提交），且响应 `resultCode` 与 HTTP 状态码一致时视为成功。HTTP `400`、`401`、`413`、`500`、`503`，以及其他状态、响应格式错误、连接失败或 15 秒请求超时均视为失败。新增记录成功入库后立即尝试推送；推送失败不回滚情报入库。待推送来源及编号保存在 `data/vulnerability_alerts/pending/`，不保存 Key 或详情正文，任务结束前补偿重试（包括之前执行留下的记录）；仍有失败则任务失败，并在执行记录错误信息中显示待重试数量。取消或服务重启后保留待推送记录，下次增量任务重新读取详情和最新 Key 配置再推送。该目录需随服务数据持久化，勿作为临时文件清理。接收端已接收但本地尚未确认成功时可能重复投递，由接收端按协议去重。

请求格式示意（`data` 实际为完整漏洞详情）：

```http
POST /v1/alerts
Authorization: Bearer <推送漏洞预警 API key>
Content-Type: application/json

{"data":{"records":[{"source":"chaitin","vulnerability_id":"CT-DEMO"}],"articles":[],"components":[],"pocs":[],"shodan_exposures":[]}}
```

以下接口均要求 JWT 登录且当前用户角色为管理员。API Key 使用 AES-256-GCM 加密后只存入 `manscan_third_party_api_keys.encrypted_key`；数据库不保留明文 Key 列，列表、单条查询及增改删响应均不返回密钥明文或密文，只返回 `key_configured`。如确有必要，可使用下方明文查询接口；该接口是唯一返回明文 Key 的接口。配置密钥丢失或更换后既有密文不可恢复。

明文 Key 上限为 8 KiB（8192 字节），可保存长 Cookie 字符串；整个 JSON 请求体最大 16 KiB。

新部署请执行 `docs/SQL/create_manscan_third_party_api_keys.sql`。已有 `encrypted_key` 列的表请先备份，在部署新版服务前执行 `docs/SQL/alter_manscan_third_party_api_keys_encrypted_key_text.sql`，将密文字段扩容为 `TEXT`，保留已有密文且无需重新加密。`docs/` 被仓库忽略规则排除，以下同步保留升级 SQL，便于随代码版本部署：

```sql
ALTER TABLE `manscan_third_party_api_keys`
    MODIFY COLUMN `encrypted_key` TEXT NOT NULL COMMENT 'AES-GCM 加密后的第三方平台 API Key';
```

前端配套：`manscan-fe/src/utils/thirdPartyApiKeys.js` 中的 `API_KEY_LIMITS.key` 和校验提示仍为 512 字节，需要同步调整为 8192 字节；`src/components/settings/ThirdPartyApiKeyManagement.vue` 的密钥输入框通过该常量设置 `maxlength`。未同步前端时，长 Key 需通过接口提交。

### 列表

- 请求方法和路径：`GET /api/v1/third-party-api-keys`
- 请求参数：`page` 可选整数，范围 `1-2147483647`，默认 `1`；`page_size` 可选整数，范围 `1-100`，默认 `10`。
- 响应格式：标准分页结构，`data` 为 `{ "page": 1, "page_size": 10, "total": 1, "total_pages": 1, "items": [...] }`；每项含 `id`（整数）、`platform_url`（字符串）、`rate_limit_per_minute`（无符号整数）、`description`（字符串）、`key_configured`（布尔值）、`created_at` 和 `updated_at`（RFC3339 时间），不含 Key。
- 错误码：`40101` 未登录，`40301` 非管理员，`40001` 页码参数非法，`50001` 查询失败。
- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/third-party-api-keys?page=1&page_size=10" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 单条查询

- 请求方法和路径：`GET /api/v1/third-party-api-keys/{id}`
- 请求参数：`id` 为必填正整数路径参数。
- 响应格式：与列表单项相同，不返回 Key。
- 错误码：`40001` ID 非法，`40101` 未登录，`40301` 非管理员，`40401` 记录不存在，`50001` 查询失败。
- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/third-party-api-keys/1" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 查询明文密钥

此接口仅允许管理员在确有必要时调用，会记录访问审计日志。响应包含敏感信息，服务端设置 `Cache-Control: no-store` 和 `Pragma: no-cache`，调用方不得记录、转发或持久化返回值。

- 请求方法和路径：`GET /api/v1/third-party-api-keys/{id}/plaintext`
- 请求参数：`id` 为必填正整数路径参数。
- 响应格式：标准响应 envelope 中的 `data` 为 `{ "key": "YOUR_PROVIDER_KEY" }`；返回已解密的 API Key 明文。
- 错误码：`40001` ID 非法，`40101` 未登录，`40301` 非管理员，`40401` 记录不存在或未配置密钥，`50001` 解密或查询失败。
- 使用示例：

```bash
curl "http://127.0.0.1:8686/api/v1/third-party-api-keys/1/plaintext" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### 新增

- 请求方法和路径：`POST /api/v1/third-party-api-keys`
- 请求参数：JSON 对象；`key` 为必填字符串且不可为空白或包含控制字符，最长 8192 字节（8 KiB）；`platform_url` 必填，仅允许带主机名且不含用户名、密码或片段的 HTTP/HTTPS URL，最长 2048 字节；`rate_limit_per_minute` 可选，范围 `0-4294967295`，`0` 表示不限制；`description` 可选，最长 512 字节。字段长度按 UTF-8 字节计算。
- 响应格式：标准响应 envelope 中的 `data` 返回配置对象，例如 `{"id":1,"platform_url":"https://api.example.com","rate_limit_per_minute":60,"description":"漏洞情报查询","key_configured":true,"created_at":"2026-10-23T10:00:00+08:00","updated_at":"2026-10-23T10:00:00+08:00"}`；不返回 Key。
- 错误码：`40001` 请求体或字段非法，`40101` 未登录，`40301` 非管理员，`50001` 加密或数据库操作失败。
- 使用示例：

```bash
curl -X POST "http://127.0.0.1:8686/api/v1/third-party-api-keys" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"key":"YOUR_PROVIDER_KEY","platform_url":"https://api.example.com","rate_limit_per_minute":60,"description":"漏洞情报查询"}'
```

### 更新

- 请求方法和路径：`PUT /api/v1/third-party-api-keys/{id}`
- 请求参数：`id` 为必填正整数路径参数；JSON 中 `platform_url` 必填，限流和描述字段同新增；`key` 可省略或为 `null` 以保留原 Key，传入字符串时必须非空白、不含控制字符且最长 8192 字节（8 KiB，按 UTF-8 字节计算）。更新按完整元信息替换处理；未提供的限流值重置为 `0`，未提供的描述重置为空字符串。
- 响应格式：标准响应 envelope 中的 `data` 返回更新后的配置对象，字段与新增响应相同；不返回 Key。
- 错误码：`40001` ID、请求体或字段非法，`40101` 未登录，`40301` 非管理员，`40401` 记录不存在，`50001` 加密或数据库操作失败。
- 使用示例：

```bash
curl -X PUT "http://127.0.0.1:8686/api/v1/third-party-api-keys/1" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"platform_url":"https://api.example.com/v2","rate_limit_per_minute":30,"description":"漏洞情报查询"}'
```

### 删除

- 请求方法和路径：`DELETE /api/v1/third-party-api-keys/{id}`
- 请求参数：`id` 为必填正整数路径参数。
- 响应格式：`{ "id": 1, "deleted_count": 1 }`。
- 错误码：`40001` ID 非法，`40101` 未登录，`40301` 非管理员，`40401` 记录不存在，`50001` 删除失败。
- 使用示例：

```bash
curl -X DELETE "http://127.0.0.1:8686/api/v1/third-party-api-keys/1" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## 漏洞情报分页查询

- 请求方法和路径：`GET /api/v1/vulnerability-intelligence-records`，需要登录。
- 请求参数：`page` 为可选正整数，默认 `1`；`page_size` 为可选整数，范围 `1-100`，默认 `10`。`source`、`vulnerability_id`、`vul_name` 为可选字符串模糊查询；`severity` 为可选字符串或字符串数组，支持逗号分隔（如 `severity=critical,high`）及重复参数（如 `severity=critical&severity=high`），多个等级按“或”匹配，每个值仍执行模糊查询，并与其他筛选条件按“且”组合。`is_poc`、`is_kev` 为可选布尔值（支持 `true`/`false`、`1`/`0`、`yes`/`no`、`y`/`n`）。`is_kev=true` 匹配数据库 `is_kev` 或 `is_vkev` 任一为 true 的记录；`is_kev=false` 匹配两者均不为 true 的记录。
- 响应格式：统一响应 envelope 中的 `data` 为分页对象，包含 `page`、`pageSize`、`total`、`totalPages`、`items`。状态 `rejected`（大小写不敏感）的漏洞记录不会出现在列表中，也不计入分页总数；空状态记录仍保留。每条记录仅返回 `source`、`vulnerability_id`、`created_at`、`updated_at`、`cvss_score`、`vul_name`、`is_kev`、`is_poc`、`severity`；`is_kev` 在数据库 `is_kev` 或 `is_vkev` 任一为 true 时为 true，否则为 false。其他数据库可空字段保持 `null`。按 `created_at DESC, id DESC` 排序。
- 错误码：`40001` 分页参数或布尔筛选参数非法，`40101` 未登录或令牌无效，`50001` 数据库查询失败。
- 使用示例：

```bash
curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  "http://127.0.0.1:8686/api/v1/vulnerability-intelligence-records?page=1&page_size=10&source=vulnx&vulnerability_id=CVE-2026&vul_name=RCE&is_poc=true&severity=critical,high&is_kev=true"
```

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "page": 1,
    "pageSize": 10,
    "total": 1,
    "totalPages": 1,
    "items": [{
      "source": "vulnx",
      "vulnerability_id": "CVE-2026-12345",
      "created_at": "2026-01-01T00:00:00Z",
      "updated_at": null,
      "cvss_score": 9.8,
      "vul_name": "示例漏洞",
      "is_kev": true,
      "is_poc": false,
      "severity": "critical"
    }]
  }
}
```

## 漏洞情报高危等级统计

- 请求方法和路径：`GET /api/v1/vulnerability-intelligence-records/stats`，需要登录。
- 请求参数：无。
- 响应格式：统一响应 envelope 中的 `data.last_7_days` 和 `data.last_30_days` 均为整数，分别表示对应时间窗口内 `critical` 与 `high` 等级合并后的记录数量；无匹配记录时返回 `0`。状态 `rejected`（大小写不敏感）的记录不计入，空状态记录仍计入。按 `manscan_vulnerability_intelligence_records` 的记录行数统计，不按漏洞编号去重；`created_at` 从请求时刻向前滚动 7×24 小时或 30×24 小时，起止时刻均包含，未来时间和空时间不计入。严重等级大小写不敏感；近 7 天计数包含在近 30 天计数中。
- 错误码：`40101` 未登录或令牌无效，`50001` 数据库查询失败。
- 使用示例：

```bash
curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  "http://127.0.0.1:8686/api/v1/vulnerability-intelligence-records/stats"
```

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "last_7_days": 3,
    "last_30_days": 7
  }
}
```

## 漏洞情报详情查询

- 请求方法和路径：`GET /api/v1/vulnerability-intelligence-records/:vulnerability_id`，需要登录。
- 请求参数：路径参数 `vulnerability_id`，必填字符串，按完整编号精确查询，去除首尾空白后长度为 1-128 字节，不允许 NUL、回车、换行或制表符。编号应按 URL 路径规则编码。
- 响应格式：统一响应 envelope 中的 `data` 包含 `records`、`articles`、`components`、`pocs`、`shodan_exposures` 五个数组，对应五张 `manscan_vulnerability_intelligence_*` 表的全部字段，字段名为数据库小写下划线命名。`records` 返回同一编号来自不同来源、状态不为 `rejected`（大小写不敏感）的记录，空状态记录仍保留；若该编号只有 `rejected` 记录，则返回 `40401`。其余数组按相同编号查询，无关联行时返回 `[]`。各数组按 `id ASC` 排序，可空字段返回 `null`。
- `components[]` 新增字段：`source`（string，来源）、`component_key`（string，条目摘要）、`default_status`（string/null）、`versions`（JSON数组/null）、`affected_raw`（JSON对象/null）。旧 VulnX 行的后三个字段为 null；cvelist 行保存 CNA 完整版本规则及适用条件。仅查看本任务结果时按响应中的 `source=cvelist` 区分；此接口没有新增 source 查询参数。版本中的 unaffected/unknown 是必须保留的例外，不能把全部 versions 都解释为受影响。原字段及错误码保持不变。

- 字段与空值约定：每条记录始终返回该表的全部字段，数据库 `NULL` 显式输出为 JSON `null`，不省略字段，也不替换为 `""`、`0`、`false` 或 `[]`。JSON 数组列（`cwe`、`vulnerability_impact`、`cpe`、`search_queries`）为 `NULL` 时返回 `null`，存储空数组时返回 `[]`；无关联行时，表对应的顶层数组返回 `[]`。详情中的 `is_kev`、`is_vkev` 分别返回原始字段，不采用列表接口的合并值。
- 错误码：`40001` 编号非法，`40101` 未登录或令牌无效，`40401` 主记录不存在，`50001` 数据库查询失败。
- 使用示例：

```bash
curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  "http://127.0.0.1:8686/api/v1/vulnerability-intelligence-records/CVE-2026-12345"
```

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "records": [{
      "id": 1,
      "source": "vulnx",
      "vulnerability_id": "CVE-2026-12345",
      "age_in_days": null,
      "category": null,
      "created_at": null,
      "updated_at": null,
      "cvss_metrics": null,
      "cvss_score": null,
      "cwe": null,
      "description": "示例描述",
      "epss_percentile": null,
      "epss_score": null,
      "max_hosts": null,
      "min_hosts": null,
      "filename": null,
      "h1_rank": null,
      "h1_reports": null,
      "impact": null,
      "vul_name": null,
      "is_auth": null,
      "is_kev": null,
      "is_oss": null,
      "is_patch_available": null,
      "is_template": null,
      "is_poc": null,
      "is_remote": null,
      "is_vkev": null,
      "ntps": null,
      "poc_count": null,
      "poc_first_seen": null,
      "product": null,
      "vendor": null,
      "remediation": null,
      "severity": null,
      "vuln_status": null,
      "vulnerability_type": null,
      "vulnerability_impact": null
    }],
    "articles": [{
      "id": 2,
      "vulnerability_id": "CVE-2026-12345",
      "added_at": null,
      "source": null,
      "url": "https://example.test/advisory"
    }],
    "components": [{
      "id": 3,
      "vulnerability_id": "CVE-2026-12345",
      "source": "vulnx",
      "component_key": "50d858e0985ecc7f60418aaf0cc5ab587f42c2570a884095a9e8ccacd0f6545c",
      "default_status": null,
      "versions": null,
      "affected_raw": null,
      "cpe": [],
      "category": null,
      "deployment_model": null,
      "industry": null,
      "product": "example",
      "summary": null,
      "vendor": null
    }],
    "pocs": [{
      "id": 4,
      "vulnerability_id": "CVE-2026-12345",
      "url": "https://example.test/poc",
      "source": null,
      "added_at": null
    }],
    "shodan_exposures": [{
      "id": 5,
      "vulnerability_id": "CVE-2026-12345",
      "product_name": null,
      "max_hosts": null,
      "min_hosts": null,
      "search_queries": null
    }]
  }
}
```

上例完整展示五张表的全部字段及 `null` 的实际响应形式。

## 攻击路径识别与过滤

部署前执行 docs/SQL/create_manscan_attack_path_tasks.sql。默认使用 hybrid 模式，由本地规则先分类、疑难路径再批量调用模型，无需安装 Claude CLI；可配置 ai.attack_path_mode: cli 回退到原单会话模式，此时需要支持 HTTP MCP、--bare 与 --strict-mcp-config 的 Claude CLI。服务端读取私有 config.yaml 中 ai.model、ai.uuap_id、ai.platform_host 及可选 ai.claude_binary。每次模型请求从 manscan_third_party_api_keys 中查找描述为 `原力平台` 的唯一记录，校验记录的 `platform_url` 主机与 ai.platform_host 一致并使用其 API Key；API Key 通过现有 auth.api_key_encryption_key 解密。无需在 config.yaml 中配置记录 ID 或 API Key；密钥不会写入文件或 API 响应。

已有包含 `input_text`、`output_text` 的任务表时，停止任务服务并备份数据库后，一次性执行 `docs/SQL/alter_manscan_attack_path_tasks_file_storage.sql`，再部署当前服务；新建表只执行建表脚本。升级脚本保留已落盘结果的文件名并删除两个正文列，不迁移旧版正文；仅有数据库正文的任务需要重新上传 TXT。

配置示例：

    ai:
      model: global.anthropic.claude-sonnet-5
      uuap_id: <服务账户的UUAP-ID>
      platform_host: ai.example.test # 替换为实际平台主机，不包含协议和路径
      attack_path_mode: hybrid
      attack_path_concurrency: 5
      attack_path_batch_size: 500
      claude_binary: /usr/local/bin/claude # 仅 cli 模式需要

`attack_path_mode` 默认 `hybrid`，可选 `hybrid` / `batch` / `cli`；并发数默认 5、范围 1–32；每批条数默认 500、范围 1–1000。未填写或数值为 0 时使用默认值，越界配置会阻止服务启动。这些配置修改后需要重启服务，不支持按上传请求覆盖。原力平台的 URL 和 API Key 必须在第三方 API Key 管理中配置，描述填写 `原力平台`；同名配置必须唯一，URL 使用服务端允许的原力平台地址或其 `/agent-api/openai` 地址。

### 提示词配置

将仓库根目录的 `prompt.yaml` 与实际使用的 `config.yaml` 放在同一目录。若通过 `MANSCAN_CONFIG_FILE` 指定配置文件，提示词文件也从该配置文件所在目录读取，不受 Claude 临时工作目录影响。文件内 `prompts` 是标识到提示词正文的映射，当前攻击路径处理使用以下五个标识：

| 标识 | 用途 |
| --- | --- |
| `attack_path_filter.system` | 恶意路径识别标准、输入可信边界和任务执行规则，作为模型分类标准，CLI 模式同时用作系统提示词 |
| `attack_path_filter.task` | 当前任务的处理要求，作为 CLI 任务提示词 |
| `attack_path_filter.tools.read_paths` | 读取路径工具的说明 |
| `attack_path_filter.tools.write_filtered_paths` | 提交恶意路径编号并写入正常路径工具的说明 |
| `attack_path_filter.tools.finish` | 完成确认工具的说明 |

编辑对应标识下的正文即可调整提示词，支持中文及 YAML 多行文本；请保留标识名称。正文支持 `{{total}}`（去重后路径总数）、`{{read_default}}`（默认读取条数）、`{{read_max}}`（最大读取条数）、`{{read_max_bytes}}`（单次路径文本字节上限）四个占位符，由后端按实际参数替换，不执行模板表达式或命令。修改提示词不会改变文件工具的硬性限制、参数结构或权限。

启用 AI 功能时，服务启动会校验提示词文件；每次任务开始执行时重新读取五段提示词，整个任务使用同一份快照。部署此版本后，修改 `prompt.yaml` 无需重新编译或重启，新开始执行的任务使用最新内容，已经运行的任务不受影响。建议先编辑临时文件，再整体替换 `prompt.yaml`，避免读取到保存过程中的不完整文件。

缺失文件、缺少标识、空正文、重复标识、无效 YAML 或未知占位符会报错，不回退到代码内默认提示词。单段正文最多 32 KiB，文件最多 1 MiB。启动校验失败会阻止 AI 处理器初始化；运行期间文件被改坏时，下一次任务在调用模型前失败，详情写入服务端日志，前端通过原任务接口获得 `failed` 状态和现有失败提示。

### hybrid 模式：Coraza + 固定版本 CRS、结构化复核与模型（默认）

1. 引擎固定为 Coraza v3.8.1，规则固定为 coraza-coreruleset/v4 v4.25.0（上游 CRS 4.25.0）。版本与校验和由根目录 go.mod / go.sum 锁定，规则从依赖的嵌入文件系统编译进程序；运行时不下载、不自动更新。旧手写攻击正则、敏感路由名单、三层手工解码和 /api/ 前缀放行逻辑已删除。
2. 每条输入建立独立的离线 Coraza 事务，执行请求 phase 1 / 2，URI 和查询参数由 Coraza 解析、转换和匹配。只做内存判断，不请求输入 URL，不解析 DNS，不执行载荷。无真实请求方法、请求头、Body 和响应时，适配层使用固定 GET / HTTP/1.1 以及固定 Host、User-Agent、Accept；这些字段不是对目标站点的观测。未加载方法限制、扫描器 UA、multipart、响应检测规则，不能作为完整 HTTP WAF 或业务越权检测器。
3. 加载 CRS 的 901 初始化、905 通用排除、920 协议规范、921 协议攻击、930–934 LFI/RFI/RCE/PHP/通用攻击、941–944 XSS/SQLi/会话固定/Java 和 949 评分规则组（该编号范围内不存在的组不加载）。运行 DetectionOnly，blocking paranoia level 为 1、detection paranoia level 为 2，不提前阻断，以便获得完整评分；审计和调试输出关闭，避免把原始路径及参数写入日志。
4. 本地排除要求 CRS 的 PL1 累计分至少 10，且至少命中两个不同的 930–944 攻击检测规则。规则的流程控制命中不作为攻击证据。低分、单规则、仅高敏感等级命中先进入下述结构化复核；无法确认时才送模型。该阈值是离线清洗策略，不是 CRS 默认阻断阈值，也不保证所有高分结果均无误报。
5. 本地保留要求输入可以可靠解析，且 CRS 完整执行成功、检测分为 0、无攻击检测规则命中。不再要求参数名属于预定义清单、参数值符合数字/布尔/日期/枚举类型；自由文本、未知参数、字符串游标、文件路径值、重复参数和可解析的编码路径，在 CRS 检查干净时直接判为正常 API，不进入模型。/api/ 前缀不参与放行，所有可可靠解析的路径都必须先执行 CRS。无法解析的 URL、非法查询编码、不支持的 URL 表示等仍视为异常可疑输入（内部原因 invalid_input），保留复核，不能把未完成检查当成零分。规则执行、事务处理或评分读取异常仍使任务失败。
6. CRS 编译实例在处理器中复用，每条路径使用独立事务；本地扫描最多使用 5 个且不超过 GOMAXPROCS 的 worker，每批有界并行并按原位置收集结果。模型与本地结果通过位置掩码合并，保留原文本和顺序；疑难路径集中落盘后批量送模型，临时目录 0700、临时文件 0600，处理结束或取消时清理。
7. processed / kept 仍表示已按顺序写出或排除的输入前缀；本地扫描期间和前方疑难批次等待模型时，进度可能暂不增长。接口方法、上传参数、响应字段与下载格式均未改变。规则加载、事务处理或评分读取失败会使任务失败，不将错误当零分放行。
8. 模型并发默认 5，所有使用该分类器的任务共享配置的请求并发闸门，而不是每个任务各占 5 个上游请求。已在配置中显式设置 1 的部署需要手动改为 5 并重启；未配置时使用新默认值。上游并发额度和 API Key 本地每分钟限额是独立限制，不能互相替代。遇到 110602 或 HTTP 429 仍共享降为单并发并退避重试，进程重启后恢复配置上限。
9. prompt.yaml 只影响疑难路径的模型判定。CRS 版本、加载范围、评分阈值和复核分流策略固定在后端，需要改代码并重新构建才能变更。规则和模型均可能误报或漏报，准确率须用独立人工标注数据验证。


#### 当前分流策略：没有可疑证据就本地保留

按用户明确要求，hybrid 取消“未知参数类型必须复核”的限制：

| 本地检查结果 | 当前去向 |
| --- | --- |
| CRS 完整执行成功、零检测分且无攻击规则命中 | 本地保留，不消耗模型 token |
| CRS 有可疑命中，但分数/规则数量不足，结构确认也未成立 | 优先复用模型缓存，未命中才进入模型复核 |
| CRS 高分多规则命中，或同参数结构确认成立 | 本地排除 |
| URL/查询编码不合法或无法可靠解析 | 作为异常可疑输入使用模型判定，优先查缓存，不默认当成正常 API |
| 引擎、事务或评分读取失败 | 任务失败，不默认保留 |

例如 `/api/search?q=手机`、`/api/items?category=books`、`/api/orders?cursor=abc123`、`/api/files?path=reports/a.csv` 和 `/api/items?id=1&id=2` 在当前定向测试中均本地保留；不因自由文本、未知类型或重复参数单独请求模型。

此策略明确接受规则漏检的取舍：“正常”表示当前本地规则没有发现可疑证据，不是业务安全证明。现有回归样本 `/api?host=127.0.0.1%3Bid`（参数解码后为 `127.0.0.1;id`）在当前固定 CRS 中零分无命中，新策略会保留，旧策略曾因未知参数类型送模；该变化已写入回归测试。结构解析仍只确认同一参数已有 CRS 命中的内容，不独立兜底所有零命中载荷。

本次使用原始 1000 条样本仅运行本地诊断：本地保留 682 条、本地排除 170 条（CRS 强证据 160、Shell 结构确认 10）、模型复核 148 条，全部为尚未确认的 CRS 可疑命中。相比旧策略 420 / 170 / 410，新增本地保留 262 条，送模比例从 41.0% 降为 14.8%，送模条数减少约 63.9%。这些是分流统计，不是准确率、token 费用或处理耗时测量；本轮未调用真实模型。

本次修改不改变上传、查询、取消、下载的请求和响应字段，也不改动 batch / cli 模式。需要重新构建并重启后端后生效；已完成任务不会自动重新处理。下方旧样本和真实模型耗时均保留为历史记录，不作为此策略的新性能或准确率结论。

#### 第二层：同一参数的结构化证据确认

对原本需要复核的 CRS 命中，增加以下纯本地解析。它们是语法/结构解析库，不是三个独立 WAF，也不是按命中数量投票。

| 层 | 固定依赖 | 确认范围 |
| --- | --- | --- |
| Shell | 新增 mvdan.cc/sh/v3 v3.14.0 的 syntax 包 | 在 host/hostname/ip/target/cmd/command/exec 参数中，确认命令替换，或字面 IP 后出现完整 Shell 命令链；须同时有同一参数的 CRS 932 命中 |
| HTML / JavaScript | 复用 golang.org/x/net v0.58.0 的 html 包、github.com/projectdiscovery/goja v0.0.0-20260618133720-acb73e419534 的 parser/ast 包 | 解析完整单根 HTML 片段，确认 script、指定事件属性或 javascript URL 中存在完整的调用/赋值/new 表达式；须同时有同一参数的 CRS 941 命中 |
| 元数据 URL | Go 标准库 net/url、net/netip | 仅在 url/uri/endpoint/target 参数中确认字面地址 169.254.169.254 的 /latest/meta-data 或 /metadata/instance 资源及子路径；须同时有同一参数的 CRS 931/934 命中 |

判定约束：

- CRS 只提供真实带 attack- 标签的 ARGS/ARGS_GET 命中，必须与结构解析的参数、攻击类别一致。其他参数、请求头、参数名命中和不同攻击类别不能交叉拼凑证据。
- 查询参数只按 URL 规则解码一次；重复参数、非法查询串、解析失败和多重编码不通过二次确认，继续保留模型复核。每条路径仍受 2048 字节限制，同一参数/类别的失败解析结果在本次事务内复用。
- Shell 只导入语法解析器，不导入 interp 或执行命令；JavaScript 只生成 AST，不创建运行时；URL 只做文本与字面地址解析，不访问目标、不查询 DNS。
- HTML 普通文本、带前后解释的代码示例、嵌在 pre 等节点中的脚本示例、不执行的 script type、仅注释和无调用/赋值的内容，不通过本层确认。普通内网/回环 URL 不因地址范围而直接判恶意。
- 有对应证据时本地排除；解析器未识别、类别不一致或无法确认时继续交给模型，绝不把多库“均未命中”当成安全证明。零分且无命中的输入按上面的新策略直接保留，不再检查业务参数类型。
- Coraza 已经通过 libinjection 实现 detectSQLi/detectXSS，不重复调用它作为独立第二票。CRS 与结构解析仍可能共同误报，完整代码片段也可能是合法业务数据；这些条件识别疑似攻击结构，不证明漏洞可利用或保证零误报。

2026-11-17 历史多层判定样本验证（尚未取消类型限制）：同一份 1000 条原始输入，本地保留仍为 420 条，本地排除由 160 增至 170 条，模型复核由 420 降至 410 条（42.0% → 41.0%，复核条数减少约 2.4%）。新增 10 条均为 CRS 与 Shell 结构的共同证据；本样本 HTML/JavaScript 与元数据 URL 层没有新增排除。仍有 262 条类型/表示歧义和 148 条未被二次确认的 CRS 命中需要复核。此结果是分流数量，不是人工标注准确率，也不表示总耗时下降相同比例。

历史真实上游复测（尚未取消类型限制）：将同样的 1000 条样本扩展为 10000 条，完整处理及结果校验耗时 24.582 秒；本地保留 4200、本地排除 1700、模型复核 4100，14 个逻辑批次、19 次实际请求、上游并发峰值 5，最终保留 6890、排除 3110。上轮对应耗时为 22.982 秒、15 次请求；虽然本轮少复核 100 条，但批次数未减少且实际调用次数增加，因此尚未证明总耗时改善。本轮未重复 10 万条真实上游测试；定向竞态测试覆盖分类、顺序、取消、有界调度与 10 万条模拟处理。后端需重新构建并重启后生效，上传及轮询脚本保持原用法。

此前的参数类型/枚举清单已从当前分流逻辑删除，不再按参数名或值是否落在该清单决定送模。输入文本仍按原样处理，不删除 request_id、业务 ID 或其他参数，也不按路径模板合并不同请求的判定。

### 模型判定持久化缓存（hybrid / batch）

服务启动后自动启用，无需新增请求参数。默认缓存文件为 `<RootDir>/data/attack-path-cache/model-decisions.sqlite`，其中 `RootDir` 是服务配置中的项目根目录。使用带索引的 SQLite 文件，按当前批次查询；不会每次扫描整个历史文件，也不会将全部历史缓存读入内存。服务重启后继续复用，首次部署从空缓存开始，不自动导入旧测试报告。使用现有 SQLite 驱动，构建和运行需支持 CGO。

处理顺序：

1. **hybrid**：仍先执行当前本地规则；本地已明确保留或剔除的路径不调用模型。不确定的路径进入模型缓存查询，命中后直接复用；未命中才发送模型。
2. **batch**：所有路径先查询模型缓存；命中直接复用，未命中调用模型。
3. 只有模型完整返回且通过处理数量、索引、协议等校验的批次，才将每条路径的“保留 / 剔除”结论事务性写入缓存。明确保留也会缓存，不会因 `false` 被误当成未命中。
4. 同一批中的重复路径只发送一次，结论映射回各原始位置；同一服务实例的并发批次共享正在分析的相同路径。不同路径仍保留配置的模型并发能力。最终输出顺序、原文和进度含义保持一致。

**匹配边界**：使用完整路径原文计算 SHA-256 摘要，包括查询参数、编码形式、大小写；不会把 `/api/a?id=1` 和 `/api/a?id=2` 混为同一条，也不自动 URL 解码或按模板合并。缓存命中不发起模型请求，因此该路径不产生新的模型 Token 费用。数据库只保存摘要、判定和创建时间，不保存路径原文、参数明文、提示词或 API Key；摘要不是加密，不应当公开缓存文件。

**失效边界**：缓存键包含模型服务地址、模型名称、实际系统提示词快照、批量协议正文、CRS 指令及显式策略版本。上述内容变化会进入新的缓存命名空间，原记录不再命中。当前策略版本绑定 Coraza 3.8.1、CRS 4.25.0 和本地证据策略；维护者升级检测依赖或修改判定语义时须同步提升 `attackPathModelCachePolicy`。如果在系统提示词中使用 `{{total}}` 等动态占位符，渲染结果变化同样会使缓存失效。服务商在相同模型名称下静默更新模型无法自动检测，需手动清缓存。缓存没有自动 TTL 或数量淘汰，同一命名空间保留第一次成功存储的结论；模型误判也会被复用，不能将命中视为独立复验。

**失败处理**：模型超时、取消、失败、空缺/非法结果不写入缓存；已成功提交的其他批次可继续复用。等待同路径的请求取消不会取消其正在共享的模型调用；若原调用自身失败或取消，本次等待者也得到失败，后续任务可重试。缓存读取或写入失败会使当前任务失败，绝不按“正常路径”放行；文件损坏或不可写会导致缓存初始化失败、阻止服务启动。任务接口仍返回现有失败状态和错误提示，未增加响应字段或错误码。

**维护**：目录权限 `0700`、数据库文件 `0600`；SQLite 运行时可能存在 `-wal`、`-shm` 辅助文件，均位于该私有目录。需要清理旧记录、强制重新判断或处理损坏时，先停止服务，将整个 `data/attack-path-cache` 目录移走备份，再启动服务自动创建空缓存。不要运行中只删除数据库主文件。不同服务进程之间不协调正在进行的模型请求，因此不要把共享数据库当作分布式去重锁；多实例可能对同时出现的首次路径重复调用模型。

此缓存不改变 `cli` 模式；只在服务启动组装的 hybrid / batch 处理器中启用，直接构造原始分类器的底层集成测试不会自动启用缓存。部署需重新构建并重启服务，上传及轮询命令继续使用原接口。

### batch 模式：全部路径使用模型判定

1. 上传、去重、任务归属、落盘、下载和取消接口保持一致。每条路径使用模型判定结果：优先复用同一判定版本的历史模型缓存，仅未命中的路径实际调用模型；不采用规则放行或仅抽样判断。
2. 服务端流式读取输入，每批最多 `attack_path_batch_size` 条，且带有明确 index 编号的路径数组 JSON 编码后最多 48 KiB；长路径或转义较多时会自动减小实际批量。每个请求只包含固定分类提示词和当前批数据，不携带其他批次历史，也不让模型调用文件读写工具。
3. 每次最多并发 `attack_path_concurrency` 个批次；收到一个完成结果后即在窗口允许时补入新批次，不再等待整组请求全部完成。未按序提交的批次数（运行中与已完成等待的合计）最多为并发数的两倍，慢批次占满窗口时施加背压，不无限预读输入。模型必须返回完整处理数量和本批恶意索引；缺少字段、越界/重复索引、截断或非预期工具响应不会提交结果，同一请求批次最多容许三次格式失败（包含在五次调用上限内）。格式失败或单次请求超时且批量超过 64 条时自动二分重新判定，最多拆分三层；子批仍失败则任务失败。每个子批重新编号并映射回原位置，绝不丢弃非法索引后继续，也不按全部正常放行；鉴权、其他 HTTP 错误和父任务取消不会触发拆批。
4. 完成分类的批次按输入顺序写入正常路径，再更新 `processed` 与 `kept`。若前面的批次尚未返回，后面的已完成批次等待按序提交，因此进度可能短暂停留后一次增长多个批次；不代表串行调用模型。
5. hybrid / batch 模式使用第三方 API Key 的 `rate_limit_per_minute`，复用进程内共享限流器；0 表示不施加该本地请求频率限制，上游自身额度仍生效。HTTP 429、业务码 110602、5xx 和可重试网络错误最多调用五次，等待使用指数退避并参考 `Retry-After`（最长等待 5 分钟），取消能中断等待。每次调用最长 45 秒，整个任务最长 24 小时。
6. 所有结果仍按原顺序、原文本写出，失败或取消不会提供半成品下载。模型判断标准读取 `attack_path_filter.system`；其他四个提示词仍校验以兼容 cli 模式，但 batch 模式的文件调度与响应结构由后端执行，不由提示词覆盖。

吞吐由实际批量、并发额度、模型延迟、路径复杂度和 API Key 限流共同决定。hybrid 的提速还取决于疑难路径比例；大量复杂数据可能仍然很慢。分钟级是优化目标，不能用本地模拟测试耗时当作真实模型的 10 万条耗时。应先用真实样本验证分类质量和请求延迟，再按并发轮次数估算大任务时间。

真实模型定向验证（读取私有配置，调用当前已配置的上游）：

    MANSCAN_TEST_AI_FORCE=1 MANSCAN_TEST_ATTACK_PATH_INPUT=/absolute/path/sample.txt go test ./server/internal/service -run '^TestHybridAttackPathProcessorAIForce$' -v -count=1 -timeout=10m

可额外设置 MANSCAN_TEST_ATTACK_PATH_REPEAT=100 将同一小样本扩展为不同 benchmark_id 参数的最多 10 万条，用于同分布吞吐检查；这种扩展不代表真实生产数据的多样性或准确率。未启用 MANSCAN_TEST_AI_FORCE 时测试自动跳过，不会调用模型。

2026-11-17 上一轮类型检查优化（尚未增加第二层）：同一份原始 1000 条样本，优化前本地保留 252、排除 160、复核 588；优化后本地保留 420、排除 160、复核 420。复核比例从 58.8% 降至 42.0%，模型输入条数减少 28.6%。减少的 168 条均来自 CRS 零分且无检测命中的未知类型输入；158 条 CRS 弱命中复核数量保持不变，剩余 262 条类型/表示歧义仍复核。这是样本的分流数量变化，不能代替独立人工标注的准确率验证，也不能单凭条数比例推断总耗时。

上一轮类型检查优化的真实上游验证结果（均包含本地扫描、模型处理和结果校验，不含上传、排队、数据库进度写入及启动编译）：

| 样本 | 结果 | 模型复核 | 实际上游请求 | 耗时 |
| --- | --- | --- | --- | --- |
| 原始 1000 条 | 完成，保留 708、排除 292 | 420 条 | 3 次 | 11.822 秒 |
| 同样本扩展 10000 条 | 完成，保留 6905、排除 3095 | 4200 条，14 个逻辑批次 | 15 次，并发峰值 5 | 22.982 秒 |
| 同样本扩展 100000 条 | 未完成；达到集成测试 8 分钟 context 上限 | 未获得完整结束统计 | 未获得完整结束统计 | 480 秒后取消 |

10000 条诊断中各已完成批次记录的共享并发闸门上限均为 5。100000 条复测出现多个 50–79 秒的逻辑批次，可能包含请求等待、重试及拆分；该轮尚未记录闸门值，不能据此确认具体延迟来源。集成测试的 8 分钟超时不改变后端任务的 24 小时上限。该轮证据确认复核输入减少 28.6%，但未证明 10 万条完整耗时优于上一版；不可按 1 万条结果线性推算或承诺分钟数。保留/排除数量是模型运行结果，未做独立人工标注的准确率验证。

可只运行本地诊断，不调用模型、不输出原始路径或参数值：

    MANSCAN_TEST_ATTACK_PATH_INPUT=/absolute/path/sample.txt go test ./server/internal/service -run '^TestAttackPathRulesProfile$' -v -count=1 -timeout=90s

2026-11-17 上一版 CRS 保守策略基线（尚未扩展类型及启用补位调度）：将 1000 条原始上传样本增加不同 benchmark_id 参数扩展为 100000 条，使用 Coraza 3.8.1 / CRS 4.25.0、上述保守分流策略及模型 5 并发，完整处理和结果校验耗时 385.896 秒（6 分 25.9 秒）。本地保留 25200 条、本地排除 16000 条、模型复核 58800 条；194 个逻辑批次实际发出 216 次上游请求（包含重试及拆分），实测上游并发峰值 5；一次请求超时后通过拆分恢复。最终保留 69779 条、排除 30221 条，完成数量、输出原文、顺序及最终进度校验通过。计时包含本地规则扫描和模型处理，不包含上传、排队、数据库进度写入或服务启动时规则编译。相同源样本扩展不能替代真实生产数据的多样性与人工标注准确率评估。

该基线策略比旧手写规则更保守，复核比例由旧样本的 6.1% 增加到当时扩展样本的 58.8%，所以即使并发提高，总耗时仍高于旧基线；不能把旧的 90.525 秒作为当前版本承诺。分类数量仅为本次模型运行结果，模型仍可能误判，重复执行可能有差异。

历史基线（旧手写规则，已替换，不适用于当前 CRS）：2026-11-16 实测：将一份 1000 条上传样本按上述方式扩展为 100000 条，使用真实 AI Force、hybrid、单并发和默认批量配置，处理与结果校验耗时 90.525 秒。64400 条由规则保留、29500 条由规则排除，6100 条疑难路径分成 24 批交给模型；最终保留 70000 条、排除 30000 条，原顺序、原文本和最终进度校验通过。此计时不包含上传、任务排队和数据库进度提交，不能代表任意 10 万条生产数据的端到端耗时。

上述旧规则基线中，同一原始样本的新旧结果有 33 条分类差异：规则新增保留 16 条简单 API 路径，新增排除 17 条命中攻击特征或敏感文件规则的路径。旧模型输出并非人工标注答案，保留数量接近也不表示分类完全一致；该吞吐测试不构成准确率评估。

### cli 模式：文件处理与工具编排

1. 上传 UTF-8 TXT，每行一条路径，允许空行和 UTF-8 BOM；上限 1 GiB，去重后最多 500000 条，每条最多 2048 字节。上传流直接去重并写入 `data/attack-path-tasks/<任务ID>/input.txt`，保留首次出现顺序，不生成 multipart 临时副本。
2. 后台每次任务执行只启动一个 Claude CLI 进程。CLI 通过专用 MCP 文件工具自行编排整份文件的读取、恶意路径判断、结果写入和完成确认；不再由服务端按固定 500 条反复启动 CLI。
3. 工具 `read_paths` 从当前任务文件读取待处理路径；Claude 可选择每次读取数量（默认 1000，最大 2000），但实际返回量还受 16000 字节预算限制，预算包含路径的 JSON 引号、转义与分隔符，并为进度元数据预留空间。这可避免大段工具结果被 CLI 转存到当前会话无法读取的临时文件，导致反复读取而不提交。未提交时重读返回相同片段，供重试或上下文压缩后继续处理。
4. 工具 `write_filtered_paths` 接收片段 ID 与恶意路径编号，直接将原始正常路径按顺序写入本地结果 TXT，并更新数据库中的 `processed`、`kept`。重复提交相同片段与判断不会重复写入。前端继续轮询现有状态接口。
5. 工具 `finish` 校验所有路径均已提交、无未处理片段，完成文件同步。CLI 成功退出且文件工具确认完成后，任务才标记 `completed`；仅返回“处理完成”等自然语言不能让任务成功。
6. 下载接口直接流式读取 `data/attack-path-tasks/<任务ID>/output.<执行租约>.txt`。数据库不保存 TXT 正文，只在 `output_file_name` 列保存受校验的结果文件名。输入和结果均必须存在对应的本地文件，不再回退读取数据库正文。

模型请求链路：`Claude CLI → 服务端本地 Messages 适配器 → 原力平台 Chat Completions 接口`。适配器读取并解密数据库密钥，附加 Authorization、UUAP-ID 和随机 REQUEST-ID，并转换工具定义、tool_use/tool_result、tool_calls 及结束原因。上游完整返回后会转为 CLI 所需的 Messages JSON/SSE；此处不是上游逐 token 实时转发。

文件工具链路：`Claude CLI → 仅回环监听、随机凭据鉴权的任务 MCP 服务 → 当前任务已打开的输入/结果文件`。CLI 只允许上述三个 MCP 工具，使用独立临时配置、严格 MCP 配置和非交互权限模式；内置通用 Shell/任意文件工具不开放。文件工具不接收任意路径、命令或替换文本，无法通过路径参数访问其他任务或服务器配置。上传路径仅作为模型判断数据，不会对这些路径发起 HTTP 请求。

cli 模式单次任务执行最长 24 小时；每次 AI Force 请求最长 5 分钟，取消和租约失效会终止执行。失败或取消的任务不提供半成品下载。结果目录应挂载持久化磁盘；多实例必须共享文件系统。反向代理需允许 1 GiB 文件及 multipart 开销，并设置合适的上传超时。模型分类仍可能误判，工具编排和大文件读取不会保证模型速度或准确率。

所有接口要求 JWT 登录，提交者只能查询、取消、下载自己的任务。接口调用方式如下。

### POST /api/v1/attack-path-filter-tasks

- 请求参数：`multipart/form-data`，必填文件字段 `file`，文件名后缀 `.txt`。不支持 JSON、单路径或普通文本提交。
- 响应格式：HTTP 202，统一 JSON 响应。`data` 包含 `id`（随机任务 ID）、`status`（初始为 `queued`）、`total`（去重后路径数）、`processed`、`kept`、`created_at`；完成后还可包含 `finished_at` 和失败时的 `error_message`。
- 错误码：40001（文件缺失、超过 1 GiB 或内容不合法）、40101（未登录）、50301（AI Force 配置未设置）、50001（输入落盘或任务持久化失败）。
- 示例：`curl -H 'Authorization: Bearer <token>' -F 'file=@paths.txt;type=text/plain' https://<server>/api/v1/attack-path-filter-tasks`

### GET /api/v1/attack-path-filter-tasks/:id

- 请求参数：路径参数 `id`，提交接口返回的任务 ID。
- 响应格式：统一 JSON 响应，`data` 为任务状态和进度；`status` 取值 `queued`、`running`、`completed`、`failed`、`cancelled`。前端可定期轮询，直到状态不再是 `queued` 或 `running`。
- 错误码：40101（未登录）、40401（任务不存在或不属于当前用户）、50001（查询失败）。
- 示例：`curl -H 'Authorization: Bearer <token>' https://<server>/api/v1/attack-path-filter-tasks/<id>`

### GET /api/v1/attack-path-filter-tasks/:id/download

- 请求参数：路径参数 `id`。
- 响应格式：任务 `completed` 时流式返回 `text/plain; charset=utf-8` 附件 `normal-api-paths.txt`，仅包含去重且删除恶意路径后的正常 API 路径，每行一条；没有正常路径时返回空文件。文件下载不使用 JSON 封装。
- 错误码：40101（未登录）、40401（任务不存在或不属于当前用户）、50301（任务未完成或失败）、50001（结果文件名为空或不合法、结果文件缺失或读取失败）。错误响应使用统一 JSON 封装。
- 示例：`curl -H 'Authorization: Bearer <token>' -OJ https://<server>/api/v1/attack-path-filter-tasks/<id>/download`

### POST /api/v1/attack-path-filter-tasks/:id/cancel

- 请求参数：路径参数 `id`。
- 响应格式：统一 JSON 响应，`data` 为取消后的任务状态；已结束的任务保持原状态。
- 错误码：40101（未登录）、40401（任务不存在或不属于当前用户）、50001（取消失败）。
- 示例：`curl -X POST -H 'Authorization: Bearer <token>' https://<server>/api/v1/attack-path-filter-tasks/<id>/cancel`

## 飞书群通知

通知配置保存到数据库表 `manscan_notifications`。服务启动时仅自动迁移通知表结构，显式采用 utf8mb4（旧通知表如为其他字符集会转换），不修改其他业务表；数据库账号需要该表的建表/变更权限。Webhook 以明文保存到 `webhook` 列，新增、修改和发送均直接使用明文地址。接口仍只返回遮蔽后的地址，更新时省略或传 null 的 `webhook` 可保留已有地址。

通知功能不依赖加密器，不执行历史密文转换，也不兼容密文发送。已有表如仍使用 `encrypted_webhook` 列，需在启动新版服务前执行 `docs/SQL/alter_manscan_notifications_plaintext_webhook.sql`，将列名改为 `webhook`；该脚本仅重命名字段，保留原值。旧记录如果仍为密文，需要通过通知修改接口重新填写完整的明文地址后才能发送。新建表使用 `docs/SQL/create_manscan_notifications.sql`。第三方 API Key 的加密配置与行为不变。

所有通知接口均需要 Bearer Token 和 `admin` 角色。普通用户不能读取、创建、修改、删除或测试全局群通知。多个启用的配置可订阅同一事件并分别发送到各自的群。

通知策略的 `description` 为可选的通知描述，最多 500 字符，保存时去除首尾空白；用于管理策略，不作为飞书卡片中的扫描简介或通知标题。创建时省略或传 null 默认为空字符串；修改时省略或传 null 保留原描述，传空字符串可清空。创建、修改、详情和列表响应均包含该字段。新版服务启动时会自动补齐该列，已有记录默认为空字符串；手动升级已存在且缺少该列的表可执行 `docs/SQL/alter_manscan_notifications_add_description.sql`，新建表使用 `docs/SQL/create_manscan_notifications.sql`。

### 通知事件和卡片字段

当前事件包括 `scan_started` 和 `high_severity_vulnerability`。`scan_started`：扫描任务已成功入库并完成运行态初始化，即将启动扫描时触发。包含 `POST /api/v1/scans` 和 `POST /api/v1/scans/:id/rescan`；恢复暂停任务不会重复发送。创建失败和参数校验失败不会发送。此处“发起”不表示主扫描子进程已经加载完模版。`high_severity_vulnerability`：扫描结果首次插入漏洞表且等级为 `high` 或 `critical` 时触发；相同 `vuln_fingerprint` 的后续命中只更新记录，不重复预警。标题按等级显示为“ManScan 新增高危漏洞”或“ManScan 新增严重漏洞”；正文保留漏洞名称、模板 ID、资产端点、扫描任务名称和发现时间，去掉等级和任务 ID。私有 `config.yaml` 中的 `notification.public_url` 设置前端站点 origin（仅接受 http/https origin，不含路径、查询或片段），用于生成 `/vulnerabilities/{漏洞ID}` 链接；环境变量 `MANSCAN_PUBLIC_URL` 优先。未设置时通知不包含漏洞链接；无效配置会阻止启动。

| 卡片字段 | 取值口径 |
| --- | --- |
| 扫描任务名称 | 本次任务规范化后的名称 |
| 发起人 | 当前请求的已认证用户名；重扫显示本次点击重扫的用户。内部调用没有认证上下文时回退任务创建人，不改变既有 `created_by` 存储/响应语义 |
| 目标数量 | `targets` 与 `inline_targets_list` 中的 CIDR 和 IPv4 末段范围先展开为全部 IP，再合并规范化去重后的目标数；尚未扣除禁扫目标，也不等于存活数量；历史已完成任务不自动重算 |
| 模版数量 | 普通扫描为按标签、严重级别、协议和 ID 条件筛选的配置候选数，并明确标注“以引擎实际加载为准”；自动映射或新模版模式在发起时尚未确定，显示“运行时确定”。能力开关、禁扫及前置指纹过滤可能继续减少实际模版数。纯截图任务显示“1（截图采集）” |
| 扫描简介 | 任务 description，空值显示“未填写”；超长内容截断展示 |
| 扫描 UA | custom_headers 中最后一个合法的 User-Agent；未指定时显示“引擎默认随机 UA（未指定固定 User-Agent）” |
| 当前系统 IP | 服务进程所在机器/容器启用的非回环网卡 IPv4/IPv6 地址，去重排序，不是客户端 IP |
| 出口 IP | 通知发送时服务进程直连 `https://api.ipify.org/` 获取公网 IPv4；失败时回退到 `https://checkip.amazonaws.com/`，每个接口请求超时 6 秒，两个接口均超时时合计约 12 秒。首个有效结果即返回，均失败时显示“获取失败”；上下文取消后不继续查询。不使用环境代理或扫描代理、不跟随重定向，仅接受有效公网 IPv4。被请求的服务会看到出口 IP；不同目的地的路由、IPv6 或扫描代理可能使用其他出口，不能保证与扫描流量一致 |

卡片样式只控制标题栏颜色，不包含独立主题。扫描发起卡片标题由触发节点传入，漏洞预警卡片按严重程度生成标题；两类卡片均使用 ManScan 小猫颜文字、图标和 note 结尾，漏洞信息按带图标的字段展示。历史样式 cat_blue、cat_orange、cat_purple 仍可提交和读取，分别映射为 blue、orange、purple；写入及接口响应统一返回颜色标识，无须修改现有数据库记录。漏洞卡片动态字段使用 plain_text；唯一的 lark_md 内容是服务端构造的固定标签“漏洞链接”和经校验的站点 origin、数据库漏洞 ID，不接受模板或扫描结果提供的 Markdown。不会发送目标明细、其他自定义 Header、代理凭证或 Interactsh Token。

自动通知通过进程内队列异步发送：扫描发起事件队列容量 128，新增高危漏洞事件队列容量 512。单次请求超时 10 秒，数据库查询超时 5 秒。发送前重新检查开关；通知失败或队列满不影响扫描，日志仅记录任务 ID、通知 ID 和固定原因，不记录 webhook。当前为尽力发送：队列不持久化，进程退出会丢失待发事件，不自动重试，避免重复群消息。已开始的发送不能被之后的关闭操作撤回。

仅支持 `https://open.feishu.cn/open-apis/bot/v2/hook/<UUID>`；不允许自定义主机、端口、查询参数、凭据或重定向。发送器直接连接飞书，拒绝解析到回环/私网/链路本地等地址，不使用环境 HTTP 代理。不支持机器人签名密钥；若机器人启用了签名校验，需要先调整机器人安全配置。可使用飞书侧 IP 白名单，关键词应与卡片中的固定文本（例如 ManScan）一致。

### 创建通知

- 方法和路径：`POST /api/v1/notifications`
- 请求参数（JSON）：

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| name | string | 是 | 1–100 字符，去除首尾空白后不能为空 |
| description | string | 否 | 通知策略描述，最多 500 字符，去除首尾空白；省略或 null 默认为空字符串 |
| enabled | boolean | 是 | true 开启自动通知，false 关闭；不能省略 |
| webhook | string | 是 | 飞书自定义机器人完整 webhook，最大 512 字符；不会明文返回 |
| event | string | 否 | scan_started 或 high_severity_vulnerability，默认 scan_started |
| style | string | 否 | blue、orange、purple、red、green、yellow、grey，仅控制标题栏颜色，默认 blue |

- 响应格式：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "id": 1,
    "name": "扫描发起通知",
    "description": "扫描任务发起时通知安全巡检群",
    "enabled": true,
    "event": "scan_started",
    "webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/********",
    "style": "orange",
    "created_at": "2026-11-25T10:00:00+08:00",
    "updated_at": "2026-11-25T10:00:00+08:00"
  }
}
```

- 错误码：40001 参数或 webhook 不合法；40101 未登录；40301 非管理员；50001 保存失败。
- 使用示例（真实地址放在环境变量中，不要提交到版本库）：

```bash
# FEISHU_WEBHOOK 和 TOKEN 由操作者在当前会话中设置。
jq -n --arg webhook "$FEISHU_WEBHOOK" \
  '{name:"扫描发起通知",description:"扫描任务发起时通知安全巡检群",enabled:true,event:"scan_started",webhook:$webhook,style:"orange"}' |
  curl -X POST 'http://127.0.0.1:8686/api/v1/notifications' \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @-
```

### 分页查询通知

- 方法和路径：`GET /api/v1/notifications`
- 请求参数：page（integer，可选，默认 1，范围 1–2147483647）；page_size（integer，可选，默认 20，范围 1–100）。
- 响应格式：`{"code":0,"message":"success","data":{"page":1,"page_size":20,"total":1,"total_pages":1,"items":[<通知对象>]}}`。通知对象同创建响应，按 ID 倒序排列。
- 错误码：40001 分页参数非法；40101 未登录；40301 非管理员；50001 查询失败。
- 使用示例：

```bash
curl -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8686/api/v1/notifications?page=1&page_size=20'
```

### 获取通知详情

- 方法和路径：`GET /api/v1/notifications/:id`
- 请求参数：id（int64，路径参数，必填，正整数）。
- 响应格式：与创建通知相同；webhook 始终遮蔽，不提供明文读取接口。
- 错误码：40001 ID 非法；40101 未登录；40301 非管理员；40401 配置不存在；50001 查询失败。
- 使用示例：

```bash
curl -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8686/api/v1/notifications/1'
```

### 修改通知与切换开关

- 方法和路径：`PUT /api/v1/notifications/:id`
- 请求参数：id（int64，路径参数，必填，正整数）；JSON 中 name、enabled 必填，规则同创建；event、style 可选，省略时分别使用 scan_started 和 blue；webhook 可选，省略或 null 保留原地址，提供时必须为新的合法完整地址，不能回传遮蔽地址或空字符串。
- description（string，可选）：最多 500 字符，去除首尾空白；省略或 null 保留原描述，传空字符串或全空白字符串清空。
- 响应格式：与创建通知相同，返回修改后的通知对象。
- 错误码：40001 参数非法；40101 未登录；40301 非管理员；40401 配置不存在；50001 保存失败。
- 使用示例（关闭通知并保留原 webhook）：

```bash
curl -X PUT 'http://127.0.0.1:8686/api/v1/notifications/1' \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"扫描发起通知","description":"扫描任务发起时通知安全巡检群","enabled":false,"event":"scan_started","style":"orange"}'
```

### 删除通知

- 方法和路径：`DELETE /api/v1/notifications/:id`
- 请求参数：id（int64，路径参数，必填，正整数）。
- 响应格式：`{"code":0,"message":"success","data":{"id":1,"deleted_count":1}}`。
- 错误码：40001 ID 非法；40101 未登录；40301 非管理员；40401 配置不存在；50001 删除失败。
- 使用示例：

```bash
curl -X DELETE -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8686/api/v1/notifications/1'
```

### 获取卡片样式

- 方法和路径：`GET /api/v1/notifications/styles`
- 请求参数：无。
- 响应格式：`{"code":0,"message":"success","data":{"items":[{"id":"blue","name":"蓝色"},{"id":"orange","name":"橙色"},{"id":"purple","name":"紫色"},{"id":"red","name":"红色"},{"id":"green","name":"绿色"},{"id":"yellow","name":"黄色"},{"id":"grey","name":"灰色"}]}}`。
- 错误码：40101 未登录；40301 非管理员。
- 使用示例：

```bash
curl -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8686/api/v1/notifications/styles'
```

### 测试群通知

- 方法和路径：`POST /api/v1/notifications/:id/test`
- 请求参数：id（int64，路径参数，必填，正整数）；无请求体。
- 行为：使用已保存的样式和 webhook 发送一张标题为“通知测试”的测试卡片，显示当前管理员、当前系统 IP 及测试说明，目标/模版数量为 0，不发起扫描。显式测试不受 enabled 开关影响。
- 响应格式：`{"code":0,"message":"success","data":{"id":1,"sent":true}}`，只有飞书 HTTP 成功且业务状态码为 0 才返回 sent=true。
- 错误码：40001 ID 非法；40101 未登录；40301 非管理员；40401 配置不存在；50001 查询失败；50301 地址解密、网络请求或飞书业务响应失败。不会向客户端返回飞书原始报错中的地址或凭证。
- 使用示例：

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8686/api/v1/notifications/1/test'
```

### 命令行初始化通知

管理员也可在项目根目录执行以下命令，用现有 config.yaml 中的数据库配置创建明文通知地址，无须启动扫描服务。配置加载仍遵循服务端统一校验。环境变量 MANSCAN_FEISHU_WEBHOOK 只用于本次配置写入，不会硬编码到程序；命令不会发送消息。同名配置已存在时拒绝重复创建，后续编辑使用通知 API。

    MANSCAN_FEISHU_WEBHOOK='<机器人完整地址>' go run ./server/cmd/notification -name '扫描发起通知' -style orange -enabled=true

参数：name（通知名称，默认“扫描发起通知”）；style（标题栏颜色，默认 orange）；enabled（默认 true）。也可用 MANSCAN_CONFIG_FILE 指向其他服务配置。预建表脚本位于 docs/SQL/create_manscan_notifications.sql。

真实飞书联调测试默认跳过，只有显式设置 MANSCAN_TEST_FEISHU_WEBHOOK 时发送一条卡片，不发起扫描：

    MANSCAN_TEST_FEISHU_WEBHOOK='<测试机器人完整地址>' go test ./server/internal/service -run '^TestNotificationFeishuLive$' -count=1 -v

## SOC 漏洞发单

- 请求方法和路径：`POST /api/v1/soc/vulnerabilities`
- 鉴权：沿用登录 JWT，`Authorization: Bearer <access_token>`；登录用户可调用。
- 用途：发单前按接收人账号查询 SOC 当前部门，再将工单字段通过 JSON POST 发给 SOC 的 `/socAdmin/sec/secResponse/api/open/process/vuln/create`。除接收部门外，不查询或填充漏洞资料、时间、标题前缀，不创建本地队列，不修改本地漏洞状态。
- 部门查询：使用同一 Cookie 向固定路径 `/socAdmin/searchInfo` POST `{"receiver":"fictional_owner"}`。要求响应 `code=200`，且 `result` 中恰有一条 `username` 与去除首尾空白后的接收人账号完全一致（区分大小写）。取该条记录的 `organizationName`，去除首尾空白后写入 `receiverDepartment`，覆盖前端可能传入的旧值。部门不得为空、超过 512 字符或含控制字符；查询失败、无精确匹配或存在多个精确匹配时停止，不发送创建工单请求。员工查询的 `code=200` 不代表创建工单成功。
- Cookie：从 `manscan_third_party_api_keys` 中匹配 `platform_url` 为服务端固定 SOC 根地址的唯一记录，经现有 API Key 服务解密 `encrypted_key` 后作为 `Cookie` 请求头。Cookie 匹配及部门查询、创建工单均使用固定 HTTP 根地址，见 `server/internal/service/soc_vulnerability_service.go` 的 `socPlatformURL`；不再匹配 HTTPS 配置，也不自动回退到 HTTPS。已有 HTTPS 平台配置需通过 API Key 管理将平台地址改为对应 HTTP 根地址。兼容根地址省略末尾 `/` 及首尾空白，不接受其他域名、路径、端口或查询参数；匹配到多条记录、没有记录或无法解密均拒绝发送。平台配置的 `key` 应保存完整 Cookie 请求头的值，例如虚构的 `session=example-session; preference=example`，不含 `Cookie:` 前缀。不要将明文直接写入 `encrypted_key`。
- 每次发单操作重新读取配置，更新 Cookie 后无须重启；部门查询和创建工单分别应用该 API Key 的共享 `rate_limit_per_minute` 限流。两次请求及限流等待共用 30 秒总超时。按当前部署要求使用 HTTP，Cookie、员工查询参数和漏洞内容通过明文传输。禁止跟随重定向；查询和创建均无自动重试。

线上与本地表现不一致时，应先检查服务进程所在主机/容器的内网 DNS、HTTP 80 端口访问、网络出口、代理环境变量，以及两套环境的平台配置和 Cookie 是否一致。`SOC 接收人部门查询失败，本次未发单` 表示员工查询阶段失败，尚未发送创建请求，不能仅凭该提示认定 Cookie 过期。

失败日志 `SOC vulnerability request failed` 提供以下诊断字段，不记录 Cookie、员工信息、请求/响应正文或底层异常原文；接口错误码和响应格式不变：

| 日志字段 | 含义 |
| --- | --- |
| `stage` | `cookie` 配置读取、`receiver_lookup` 员工查询、`create` 创建工单 |
| `reason` | `platform_not_found`/`duplicate_platform` 平台记录缺失/重复；`read_key_failed` 密钥读取或解密失败；`dns` 解析失败；`timeout` 超时；`tls_certificate` 证书验证失败；`connection` 网络连接错误；`authentication_or_redirect` HTTP 401/403/3xx；`http_status` 其他非 2xx；`invalid_json` 非法 JSON；`response_field_type` 字段类型不符；`missing_code`/`missing_result` 员工响应缺少字段；`business_rejected` 员工查询业务状态不符合要求；`employee_match_count` 员工未唯一精确匹配；`invalid_department` 部门无效 |
| `http_status` | HTTP 错误或响应读取异常时记录实际状态；`0` 表示该错误未附带 HTTP 状态，不能据此判断是否收到响应 |
| `soc_code` | 员工查询的非预期业务状态值，其余情况为 `null`；不等同于 HTTP 状态 |

例如 `stage=receiver_lookup, reason=connection` 应检查线上容器到 HTTP 80 端口的连通性；`reason=business_rejected, soc_code=0` 表示已收到并解析 JSON，但不符合当前要求的 `code=200`，应核对 SOC 接口契约。不要通过禁用 TLS 证书校验或跳过员工校验规避错误。

请求为单个 JSON 对象，最大 4 MiB。不接受未知字段，包括前端指定的 `cookie`、目标 URL 或 API Key ID。字段名与 SOC 一致，使用下表的驼峰命名。除由服务端查询填充的 `receiverDepartment` 外，标记为“否”的字段省略或传 `null` 时不会发给 SOC；显式传入合法的 `0` 或空字符串时保留原值。下表的必填要求是本接口的基础校验，SOC 可能要求补充其他字段，其业务校验结果通过响应返回。所有文本长度上限按字符数校验。

| 参数 | 类型 | 本接口必填 | 说明 |
| --- | --- | --- | --- |
| `title` | string | 是 | 标题，非纯空白，最多 512 字符；不追加前缀 |
| `tag` | string | 否 | 工单标签，最多 64 字符，由前端填写 |
| `source` | integer | 否 | 1 审计渗透、2 主机漏扫、3 Web 漏扫、4 SRC、5 众测平台、6 其他、8 组件扫描、9 代码安全扫描、10 SCA |
| `level` | integer | 否 | 1 低危、2 中危、3 高危、4 严重 |
| `type` | integer | 否 | 1 基础架构、2 系统运维、3 应用漏洞、4 业务安全、5 客户端漏洞、6 其他 |
| `subType` | integer | 否 | 子类型，正整数，具体取值由 SOC 定义 |
| `detail` | string | 是 | 漏洞详情，非纯空白，最多 262144 字符；按原文发送，不拼接 HTML |
| `repairPlan` | string | 否 | 修复方案，最多 262144 字符 |
| `findTime` | string | 否 | 发现时间，最多 64 字符，具体格式由 SOC 校验 |
| `auditTime` | string | 否 | 审核时间，最多 64 字符，具体格式由 SOC 校验 |
| `receiver` | string | 是 | 接收人账号，非纯空白，最多 256 字符；去除首尾空白后用于部门查询和创建工单 |
| `receiverDepartment` | string | 否 | 兼容旧请求的接收部门字段，最多 512 字符；前端应省略，服务端始终查询当前部门并覆盖传入值 |
| `knockerErp` | string | 否 | 知悉人，最多 2048 字符 |
| `assetsInfo` | string | 否 | 资产信息，最多 65536 字符 |
| `assetType` | string | 否 | 资产类型，最多 64 字符 |
| `timeoutNotice` | integer | 否 | 0 关闭、1 开启超时提醒，不设置默认值 |
| `riskSourceType` | string | 否 | 风险来源类型，最多 128 字符 |
| `riskRatingInfo` | integer | 否 | 风险等级信息，1–4；不从 `level` 自动复制 |

请求示例（账号、地址和工单内容均为虚构数据）：

```bash
curl -X POST 'http://127.0.0.1:8686/api/v1/soc/vulnerabilities' \
  -H 'Authorization: Bearer <access_token>' \
  -H 'Content-Type: application/json' \
  -d '{
    "title": "示例漏洞工单",
    "tag": "上线后漏洞",
    "source": 3,
    "level": 3,
    "type": 6,
    "subType": 1,
    "detail": "示例漏洞详情，由前端填写",
    "repairPlan": "示例修复方案",
    "findTime": "2026-12-10 10:00:00",
    "auditTime": "2026-12-10 10:00:00",
    "receiver": "fictional_owner",
    "knockerErp": "fictional_observer",
    "assetsInfo": "https://asset.example.test/",
    "assetType": "其他",
    "timeoutNotice": 0,
    "riskSourceType": "",
    "riskRatingInfo": 3
  }'
```

响应格式：`{"code":0,"message":"success","data":{"status":<SOC整数状态>,"message":"<SOC业务消息>","data":<SOC整数结果或null>}}`。

- 外层 `code=0` 仅表示收到 HTTP 2xx 且结构有效的 SOC 响应，**不能单独据此显示“发单成功”**。
- `data.status`、`data.message`、`data.data` 保留 SOC 业务结果；非成功业务状态也原样返回，不改写为成功。创建成功时整数结果可供前端按 SOC 约定使用。
- 现有 dray 代码只定义了这些响应字段，没有定义成功状态值，本接口不推测成功状态码。前端应按 SOC 的正式状态约定判断结果。消息应作为文本展示，不作为 HTML 执行。
- 响应不包含 Cookie 或 API Key 配置；不记录请求正文、Cookie 或远端原始响应。

错误码：

| HTTP 状态 | `code` | 含义 |
| --- | --- | --- |
| 400 | 40001 | 必填项为空、类型/长度/枚举不合法、未知字段、多个 JSON 值或请求体过大；不会请求 SOC |
| 401 | 40101 | 未登录或登录态无效 |
| 503 | 50301 | Cookie 配置缺失、重复或解密失败；限流等待失败；SOC 401/403/重定向；网络错误、超时、非 2xx、非预期 JSON 或响应大于 1 MiB；部门查询业务码非 200、员工未唯一精确匹配、部门为空或无效。具体原因见 `message` |

部门查询阶段失败时，本次未发送创建工单请求。创建工单阶段发生网络错误、超时、响应异常等情况时，SOC 可能已经创建工单，本接口不会自动重试；再次提交前应先到 SOC 核实。该接口不做工单去重，重复提交可能产生多张工单。

## 主机监控指标列表

- 请求方法和路径：`GET /api/v1/monitor/metrics`
- 鉴权：登录 JWT，`Authorization: Bearer <access_token>`；登录用户可调用。
- 请求参数：无；不支持指定远程主机、路径、历史时间或分页。
- 范围：当前 ManScan 服务实例可见的系统资源、由该实例启动的扫描子进程及外部请求。在容器中不保证等同于物理宿主机或 cgroup 配额，多实例结果不合并。
- 九类指标后台每 60 秒采集并将完整快照写入数据库；扫描数据占用由独立工作协程每 60 秒统计，快照使用最近完成的占用结果。接口读取最新快照，首次采样完成前会按需读取内存和存储容量，不触发历史写入。历史保留最近 7 天；服务重启后依赖累计调用统计重新开始，已有历史仍可查询。
- 响应带 `Cache-Control: no-store`，建议前端每 60 秒刷新。操作系统采集或文件系统阻塞可能延长采样周期，应结合 `sampled_at` 判断新鲜度。速率按照实际采样间隔计算。

公共响应结构：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `code` / `message` | integer / string | 统一响应，成功为 `0` / `success` |
| `data.collected_at` | string | 最近一次组装快照的 UTC RFC3339 时间，不表示所有指标同时采样 |
| `data.items` | array | 九项指标列表，前端应按 `key` 查找 |
| `items[].key` / `name` | string | 指标标识及展示名称，见下表 |
| `items[].unit` | string | `bytes`、`percent`、`bytes/second` 或 `mixed` |
| `items[].status` | string | `ok` 正常、`warming_up` 等待样本、`partial` 部分可用、`unavailable` 无法采集 |
| `items[].message` | string | 正常为空，其他状态为不含底层敏感信息的提示 |
| `items[].sampled_at` | string，可省略 | 后台快照时间；初次未采样及不可用时可无此字段。内存和存储使用外层时间 |
| `items[].total` / `used` / `available` | integer/null | 内存及存储容量，单位字节；其他指标及容量采集失败时为 null |
| `items[].used_percent` | number/null | 内存及存储 `used / total × 100`，四舍五入两位；其他项为 null |
| `items[].details` | object/array，可省略 | 新增七类指标的具体数据，见下文；未采集或不可用时可无此字段 |

| key | name | unit | details 类型 |
| --- | --- | --- | --- |
| `host_memory` | 主机内存 | bytes | 无 |
| `host_storage` | 主机存储 | bytes | 无 |
| `host_cpu` | CPU | percent | object |
| `host_network` | 网络流量 | bytes/second | array |
| `host_disk_io` | 磁盘 I/O | mixed | array |
| `scan_processes` | 扫描子进程 | mixed | object |
| `scan_data_usage` | 扫描数据占用 | bytes | array |
| `service_runtime` | 服务运行状态 | mixed | object |
| `external_dependencies` | 外部依赖 | mixed | object |

### 内存及存储容量

内存 `used = total - available`，可用内存包含系统可回收缓存。存储采集项目根目录下 `data` 所在文件系统的整体容量，不是目录大小，也不是所有磁盘之和。目录不存在或不可访问时存储项不可用。文件系统存在预留空间时 `used + available` 可小于 `total`。

### CPU

`details` 字段：`logical_cores`（integer，逻辑核心数）、`used_percent`（number/null，所有核心合计归一到 0–100）、`cores`（array，每项包含 `name` string 和 `used_percent` number/null）。基于连续两次 CPU 累计时间差计算，idle 和 iowait 不计入忙碌时间，不重复计入 guest 时间。首个样本、核心变化或计数器重置时相应百分比为 null，整体状态为 `warming_up`。

### 网络流量

`details` 按网卡名称排序，包含所有可见网卡（含回环和虚拟网卡），不汇总，以免重复计数。每项字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `name` | string | 网卡名，不包含 IP/MAC |
| `bytes_sent` / `bytes_received` | integer | 系统累计发送/接收字节 |
| `send_bytes_per_second` / `receive_bytes_per_second` | number/null | 相邻样本字节差除以实际秒数 |
| `errors_in` / `errors_out` | integer | 系统累计收/发错误包数 |
| `drops_in` / `drops_out` | integer | 系统累计收/发丢包数 |

首个样本、新出现网卡、计数器回退时速率为 null，累计计数仍可用。采集失败后下一次先重新建立基线。

### 磁盘 I/O

`details` 按设备名排序，每项包含：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `name` | string | 操作系统设备标识 |
| `read_bytes` / `write_bytes` | integer | 系统累计读/写字节 |
| `read_bytes_per_second` / `write_bytes_per_second` | number/null | 区间读/写吞吐字节每秒 |
| `read_iops` / `write_iops` | number/null | 区间读/写操作次数每秒 |
| `read_latency_ms` / `write_latency_ms` | number/null | Linux 下区间累计读/写耗时增量除以操作数增量，单位毫秒；无操作、计数器回退或非 Linux 时为 null |

首个样本及新设备的速率为 null。无设备或系统不支持时为 `unavailable`。物理磁盘、分区、逻辑设备可能重叠，不应直接累加所有设备，也不保证等同于 `data` 所在磁盘。

### 扫描数据占用

`details` 每项为 `key`（string）、`source`（`filesystem` 或 `database`）、`bytes`（integer）、`files`（integer，文件数或截图记录数）、`status`（`ok`/`partial`/`unavailable`）。

| key | 来源和口径 |
| --- | --- |
| `responses` | `data/responses` 下的原始响应及归档文件 |
| `runtime` | `data/runtime` 内的运行态文件，排除 `.log`、`.jsonl`、`.zip` 日志及归档文件 |
| `cache` | 仅统计 `data/project` 及其子目录内的普通文件 |
| `screenshots` | 数据库截图表的 `image_size` 合计和记录数；原始图片字节，不是 base64 大小或 MySQL 物理占用 |

新采样仅返回以上四项，不再计算或返回 `logs`、`temporary`、`other`。跳过 `data/tmp`、`data/cache`、`data/attack-path-cache` 及其他未纳入的目录。已保存的历史快照保留当时的分类和统计口径，直到超过 7 天被清理。

目录遍历不读取文件正文、不跟随符号链接，只统计普通文件逻辑长度；稀疏文件、硬链接、压缩、文件系统开销可能导致与磁盘实际占用不同。各文件系统分类互斥。每轮最多遍历 100 万条目，合作式时间预算 8 秒（阻塞的系统调用无法强制中止）；超预算、权限错误或并发文件变动时返回部分结果，`partial` 字节是已统计部分，不能当作完整值。根目录无法打开时分类标记 `unavailable`。截图查询失败单独标记不可用，不回传 SQL 或图片内容。缺少文件的正常分类为 0。

### 服务运行状态

`details`：`pid`（integer）、`started_at`（UTC RFC3339，服务 Run 初始化时间）、`uptime_seconds`（number）、`version`（Go 构建版本，开发构建可能为 `(devel)`/`unknown`）、`revision`（构建内嵌 VCS 提交标识，可能为空）、`modified`（boolean，构建时工作区是否修改）、`go_version`、`os`、`architecture`（string）。读取快照不意味着数据库或全部依赖健康。

### 扫描子进程

`details`：`count`（integer，当前登记进程总数）、`truncated`（boolean）、`items`（array，按 PID 排序，最多 256 项）。只统计本实例明确启动登记的主扫描 `scan`、主动指纹 `fingerprint`、端口扫描 `port_scan` 工作进程，不按进程名扫描整台主机，不包含 Chrome 等孙进程及外部手工启动的扫描器。开发环境使用 `go run` 时可能显示启动器的资源，部署使用编译后二进制可直接反映扫描器。

每项：`pid`、`task_id`（integer）、`phase`（上述 string）、`started_at`（UTC RFC3339）、`runtime_seconds`（number）、`cpu_percent`（number/null）、`rss_bytes`（integer/null）、`status`（`ok`/`unavailable`）。CPU 为区间进程用户态和内核态 CPU 秒数占墙钟秒数的百分比，单核满载为 100，多核可超过 100；首样本为 null。RSS 为当前驻留内存。通过创建时间和父 PID 验证进程身份；进程已退出、权限不足、身份不匹配时数值不可用。生命周期结束会撤销登记，最多一个采样周期后反映到快照。

### 外部依赖

`details.items` 固定包含 `soc`、`feishu`、`vulnerability_alert`、`ai_force`。只被动记录这些服务真实发出的 HTTP 调用，不发健康探测、通知或测试工单；没有请求时为 `unobserved`，不意味着服务健康或已配置。不包含漏洞情报抓取器等其他外部调用。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `name` | string | 固定依赖标识 |
| `status` | string | 最近完成请求的 `ok`/`failed`，从未完成为 `unobserved` |
| `requests` / `failures` | integer | 本进程启动以来已完成请求数/失败数 |
| `in_flight` | integer | 已发起但尚未结束的请求数 |
| `failure_percent` | number | `failures / requests × 100`，无请求为 0 |
| `average_duration_ms` | number | 已完成请求平均耗时，毫秒，无请求为 0 |
| `last_duration_ms` | number/null | 最近完成请求耗时，含响应体读取直至关闭，不含调用前限流等待 |
| `last_http_status` | integer/null | 最近完成请求 HTTP 状态；传输失败为 0，无记录为 null |
| `last_completed_at` / `last_success_at` | string/null | 最近完成/最近 HTTP 层成功时间 |

传输或响应体读取/关闭出错，以及非 2xx 状态均计失败。**HTTP 2xx 即使业务拒绝也可能计为 HTTP 层成功**，不能据此判断 SOC 发单或消息投递成功。SOC 查询部门和创建工单分别计一次请求；调用前配置、参数或限流失败不会产生 HTTP 计数。沿用各客户端原来的 TLS、代理、目标校验和重定向策略。聚合数据不包含 URL、Cookie、令牌、请求/响应正文和原始异常。

### 使用示例与错误码

```bash
curl 'http://127.0.0.1:8686/api/v1/monitor/metrics' \
  -H 'Authorization: Bearer <access_token>'
```

以下为响应片段，展示内存和 CPU 的结构；实际 `items` 包含九项，容量为虚构示例：

```json
{
  "code": 0,
  "message": "success",
  "data": {
    "collected_at": "2026-12-11T02:00:05Z",
    "items": [
      {"key":"host_memory","name":"主机内存","unit":"bytes","status":"ok","message":"","total":8589934592,"used":4294967296,"available":4294967296,"used_percent":50},
      {"key":"host_cpu","name":"CPU","unit":"percent","status":"ok","message":"","total":null,"used":null,"available":null,"used_percent":null,"sampled_at":"2026-12-11T02:00:05Z","details":{"logical_cores":2,"used_percent":37.5,"cores":[{"name":"cpu0","used_percent":25},{"name":"cpu1","used_percent":50}]}}
    ]
  }
}
```

| HTTP 状态 | `code` | 说明 |
| --- | --- | --- |
| 401 | 40101 | 未登录或登录态无效 |
| 500 | 50001 | 登录鉴权服务异常 |
| 503 | 50301 | 请求取消或监控服务无法提供结果，`message` 为“获取监控指标失败，请稍后重试”，`data` 为 null |

单项不可用不会导致整个接口失败，前端应检查每项 `status`、时间及 null 字段。服务运行状态等可用时，即使内存和磁盘同时失败也返回 HTTP 200 的列表。


### 历史存储与部署

- 数据库表：`manscan_monitor_metric_snapshots`，使用服务已有的 MySQL。每个实例每轮写入一条包含九类指标的 JSON 快照，字段为 `id`、`instance_id`、`collected_at` 和 `payload`，按实例/时间及过期时间建立索引。部署前在应用数据库中手动执行 [建表 SQL](../docs/SQL/create_manscan_monitor_metric_snapshots.sql)，服务启动不会自动创建此表。未建表时历史写入和清理会失败并记录日志，历史查询返回 503；最新指标仍可读取。
- 启动立即采样，之后每 60 秒采样；正常运行约 1,440 条/天、10,080 条/7 天/实例。实际存储量取决于 CPU 核心、网卡、设备和扫描子进程数量及数据库开销。
- 内存仅保留最新快照和计算速率所需的上次计数器，不累积历史。数据库写入失败时最新指标仍可读取，记录固定错误日志并在下轮继续保存新样本；不缓存或补写失败样本，历史中会出现缺口。
- 保留窗口为最近 7 × 24 小时。启动及每分钟分批清理过期记录（包括已停止实例的数据），每批最多 1,000 条，每轮最多 100 批并设置 15 秒超时。正常清理有约一分钟延迟；服务停止、数据库故障或积压时物理删除可能更晚。历史接口始终过滤 7 天以前的数据。
- 可选环境变量 `MONITOR_INSTANCE_ID`：实例的稳定唯一名称，例如 `scanner-node-a`。存储和响应中使用其 SHA-256 摘要。未设置时从主机名、项目根目录及服务监听地址派生；同一部署重启保持一致。容器重建或部署路径变化时建议显式设置，多个实例必须设置不同值。历史查询只返回处理请求实例的记录，多实例部署应使用粘性路由或直接访问对应实例。
- 采集和写库使用超时，资源慢调用可能延长实际周期；不并发堆积采集任务。扫描占用统计独立进行，单轮预算 8 秒；请根据每项 `sampled_at` 判断实际时间，首次快照可能仍显示 `warming_up`。不会回填部署前的历史。

### 查询监控历史

- 方法及路径：`GET /api/v1/monitor/metrics/history`
- 鉴权：同最新指标接口，要求登录 JWT；登录用户可查看当前实例的监控历史。
- 响应头：`Cache-Control: no-store`。

| 请求参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `start_time` | string | 否 | RFC3339 时间（带时区），包含此时间；默认当前时间前 7 天，早于保留窗口的部分自动截断 |
| `end_time` | string | 否 | RFC3339 时间（带时区），不包含此时间；默认当前时间，未来时间自动截断；原始 start 必须早于 end |
| `limit` | integer | 否 | 每页快照数，默认 60，范围 1–100 |
| `cursor` | string | 否 | 上一页的 `next_cursor`，首次省略；正整数形式的游标，与原时间条件一起传入 |

返回按入库 ID 倒序排列（通常为采集时间倒序），使用游标分页，无全量 count 查询。建议翻页固定 `start_time` / `end_time`。过期窗口始终随当前时间推进，翻页期间已过期的记录不会返回。

| 响应字段 | 类型 | 说明 |
| --- | --- | --- |
| `code` / `message` | integer / string | 成功为 `0` / `success` |
| `data.instance_id` | string | 当前实例的稳定摘要标识 |
| `data.items` | array | 快照列表；每项包含 `collected_at` 和九项 `items`，字段与最新指标接口一致；空历史返回 `[]` |
| `data.next_cursor` | string | 有下一页时非空，末页为空字符串 |

```bash
curl --get 'http://127.0.0.1:8686/api/v1/monitor/metrics/history' \
  -H 'Authorization: Bearer <access_token>' \
  --data-urlencode 'start_time=2026-12-11T00:00:00Z' \
  --data-urlencode 'end_time=2026-12-11T01:00:00Z' \
  --data-urlencode 'limit=60'
```

尚无历史时响应示例（实例标识为虚构摘要）：

```json
{"code":0,"message":"success","data":{"instance_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","items":[],"next_cursor":""}}
```

| HTTP 状态 | code | 说明 |
| --- | --- | --- |
| 400 | 40001 | 参数格式、时间顺序、分页限制或游标不合法 |
| 401 | 40101 | 未登录或登录态无效 |
| 500 | 50001 | 登录鉴权服务异常 |
| 503 | 50301 | 历史读取失败、数据库不可用或请求取消；提示“获取监控历史失败，请稍后重试”，不暴露 SQL 或底层错误 |
