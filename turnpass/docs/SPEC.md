# turnpass 规范（SPEC）

本文件定义 turnpass 的字节级签名规范、数据形状、差分约束建模与审计判决
规则。实现以本文件为准；所有示例均为离线演练假数据。

## 1. 规范 JSON（Canonical JSON）

需要签名或逐字节比较的对象，统一序列化为规范 JSON：

1. 顶层必须是对象或数组；字典键必须是字符串；
2. 字典按键的 UTF-8 码位升序输出（Python `sorted` 默认序）；
3. 不输出任何多余空白，分隔符固定为 `,` 与 `:`；
4. 字符串用 `json.dumps(ensure_ascii=False)` 转义，整体按 UTF-8 编码；
5. 仅允许 `str / int / bool / null / dict / list`；禁止浮点、NaN、Infinity；
6. 整数不带小数点，布尔与空仅 `true` / `false` / `null`。

参考实现见 `turnpass/canon.py`。同一语义内容在任何机器上得到相同字节串。

## 2. HMAC-SHA256 信封

信封是自描述对象：

```json
{"alg":"HMAC-SHA256","kid":"test-2026-1","payload":{...},"sig":"<hex>"}
```

* 签名输入 = `canonical_json({"alg","kid","payload"})` 的 UTF-8 字节，
  **不含 `sig`**；
* `sig = HMAC_SHA256(secret, 输入).hex()`（小写十六进制）；
* 验签重新计算签名并以 `hmac.compare_digest` 常量时间比较；
* 信封标识 `envelope_id = "env:" + SHA256(canonical_json(完整信封)).hex()`，
  任何字节改动都会改变标识。

密钥文件形状：

```json
{"keys":[{"kid":"test-2026-1","alg":"HMAC-SHA256","secret_b64":"..."}]}
```

## 3. 票据字段

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `ticket_id` | str | 票据逻辑标识，改期不变 |
| `generation` | int ≥1 | 签发代，初代 1，改期连续递增 |
| `session` | str | 场次，改期不可改变 |
| `purpose` | str | 用途 |
| `seq` | int ≥0 | 票序 |
| `window_start`,`window_end` | int | 有效窗口（闭区间，`end≥start`） |
| `issued_at` | int | 签发模拟时刻，`≤ window_start` |
| `replaces` | str\|null | 初代 null；改期为前版 `envelope_id` |
| `holder_id` | str | 假人员标识 |

校验规则：初代 `replaces` 必须为 null；`generation>1` 必须引用存在的前版、
代际恰增 1、`ticket_id` 与 `session` 与前版一致。

## 4. 回执与请求指纹

回执 payload：

```json
{"receipt_id":"rcpt:...","op":"redeem","request_id":"...",
 "result":"ACCEPTED|REJECTED","reason":null,
 "commit_seq":7,"detail":{...}}
```

* `receipt_id = "rcpt:" + SHA256(canonical_json({"op","request_id"})).hex()`；
* 回执整体再签一个 HMAC 信封存储；
* 请求指纹 `request_hash = SHA256(canonical_json(请求去掉 request_id))`。

幂等：`(request_id, op)` 唯一；指纹相同则重放原回执信封，不同则
`REQUEST_CONFLICT`，并回传两份指纹。

## 5. 模拟时间与闸口

* 所有时间是整数模拟时钟，工具从不读取系统时钟；
* 闸口注册：`gate_id`、整数偏移区间 `[offset_lo, offset_hi]`、
  受理场次 `sessions`；闸口数 ≤ 14，偏移绝对值 ≤ 10⁹；
* 扫描记录：`record_id`、`gate_id`、`observed_at`（本地读数）、
  `envelope_id`、`commit_seq`（全局唯一提交序）、`commit_at`。

## 6. 差分约束建模

### 6.1 变量与约定

* 零节点 `x0 = 0`；
* 每次扫描一个真实时间变量 `t_s`；
* 每台闸口一个**负偏移**变量 `q_g = −offset_g`。引入负偏移是因为现场
  关系含加号 `t + offset = observed`，而差分约束只能表达差。

### 6.2 边（统一形状 `x_u − x_v ≤ w`，图边 `v → u`，权 `w`）

偏移域：`offset ∈ [lo,hi]` 等价 `q ∈ [−hi,−lo]`，加
`q ≤ −lo` 与 `−q ≤ hi` 两条边。

读数等式 `t − q = observed`：

* `t − q ≤ observed`
* `q − t ≤ −observed`

窗口（闭区间）：`t ≥ window_start` 写 `x0 − t ≤ −window_start`；
`t ≤ window_end` 写 `t − x0 ≤ window_end`。

存活期：`t ≥ issued_at`；死亡时刻 `death_at`（改期替换或作废的最早
精确时间）要求 `t < death_at`，整数化为 `t ≤ death_at − 1`。

同闸口先后：读数 `obs_a < obs_b` 则 `t_b − t_a = obs_b − obs_a`，
加等式两条边；读数相等则 `t_a = t_b`。

首兑保护：候选接受时，同信封每个可能有效的竞争扫描要么被证无效
（窗口外/未签发/已死亡的取反边），要么严格更晚
`t_other − t_candidate ≥ 1`，即 `t_candidate − t_other ≤ −1`。

### 6.3 求解

全源 Bellman-Ford：

* 对角距离变负即存在负环，系统无整数解；
* 变量最紧区间 `[lo,hi] = [−D[node][0], D[0][node]]`，`D` 为最短路矩阵；
* 整数权重保证可行时存在整数解，故整数域与实数域可行性一致；
* 复杂度 `O(n²·m)`，与偏移域宽度无关，十亿偏移不产生枚举成本。

首兑保护含析取（竞争扫描"无效"或"更晚"二选一），由 `audit.accept_feasible`
的分支定界处理：每个竞争扫描二分，每个分支先判可满足性再递归，
任一可行分支即接受可行。

## 7. 拒绝理由（拒绝可行性 R0–R3）

* **R0 硬规则**：场次不符、提交早于本代签发、作废提交后才送达——与偏移无关；
* **R1 窗口外**：可行真实时间区间与窗口不重合（边界冲突给出两区间与压界边）；
* **R2 未签发/已死亡**：存在 `t < issued_at` 或 `t ≥ death_at` 的赋值；
* **R3 双花**：同信封另一扫描在严格更早真实时间有效兑付。

## 8. 判决表

| 接受可行 | 拒绝可行 | 判决 |
| --- | --- | --- |
| 是 | 否 | `ACCEPT` |
| 否 | 是 | `REJECT` |
| 是 | 是 | `BOTH` |
| 否 | 否（基础系统负环） | `INCONSISTENT_CASE` |

最短反例：贪心删除扫描记录，保持目标判决不变的最小 `record_id` 集合。
BOTH 分别给出接受见证与拒绝见证。

## 9. SQLite 账本约束

* 每个写操作一个 `BEGIN IMMEDIATE` 事务，`busy_timeout=30000`，WAL 模式；
* 表：`meta / gates / tickets / requests / ledger_events`；
* `requests` 以 `(request_id, op)` 为主键保存签名回执与请求指纹；
* `tickets` 状态机：`ACTIVE → SUPERSEDED / REVOKED / REDEEMED`；
* 并发进程由文件锁串行，提交序单调，形成可审计的确定先后。

## 10. verify LOG 日志包

```json
{"format":"turnpass-log/v1","schema_version":1,
 "gates":[...],"tickets":[<信封>],
 "events":[{"commit_seq","kind","at","envelope_id",
            "scan_record_id","request_id","detail"}],
 "requests":[{"request_id","op","request_hash",
              "receipt_envelope":<信封>,"created_commit_seq"}]}
```

复核只使用包内数据；签名、版本链、提交序、回执原文与兑付复算任一不通过
即整体 `ok:false`，CLI 以 exit 3 返回。
