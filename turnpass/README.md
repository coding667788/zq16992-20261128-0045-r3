# turnpass —— 离线演练票据核验与账本工具

一张临时通行票被两个演练闸口**同时扫描**时，后台必须能给出一致结论。
`turnpass` 是面向离线演练的票据核验与账本工具：夹具只有假人员、假闸口、
公开测试密钥和模拟整数时钟，**没有任何外部账号或设备**，仅依赖
Windows Python 3.12 标准库（`hmac`、`hashlib`、`sqlite3`、`json`、
`argparse`、`subprocess`）。

---

## 1. 它解决什么问题

闸口本地时钟有整数偏移区间，现场记录可能乱序投递。同一张票的两次扫描
在不同的偏移解释下，谁先谁后可能有歧义。`turnpass` 不猜一个"正确时钟"，
而是：

1. 用 **HMAC-SHA256 规范 JSON 信封**保证票据/回执内容不可篡改、可逐字节重放；
2. 用 **SQLite 单写事务（`BEGIN IMMEDIATE`）**把并发写串行化，给出可审计先后；
3. 用**整数差分约束系统**（Bellman-Ford 负环判定）在**所有合法解释**上
   量化候选兑付的命运，绝不逐刻枚举（偏移可达十亿、闸口最多 14 台）。

## 2. 目录结构

```
turnpass/
├── run.py                  # -I 隔离模式下的 CLI 入口（注入包路径）
├── run_tests.py            # 一键跑全部 unittest
├── turnpass/
│   ├── canon.py            # 规范 JSON（字典键排序、无空白、UTF-8）
│   ├── crypto.py           # HMAC-SHA256 信封、密钥环、请求内容指纹
│   ├── model.py            # 票据/回执/闸口/审计事件数据结构与校验
│   ├── dcs.py              # 整数差分约束系统（全源 Bellman-Ford + 负环）
│   ├── audit.py            # audit CASE：全解释判决 + 最短反例 + 边界冲突
│   ├── ledger.py           # SQLite 账本：issue/reschedule/revoke/redeem
│   ├── verify.py           # verify LOG：四层离线重建复核
│   └── cli.py              # UTF-8 JSON 命令行
├── tests/
│   ├── test_canon_crypto.py
│   ├── test_dcs.py
│   ├── test_audit.py
│   ├── test_ledger.py      # 含两个独立进程并发兑付（subprocess）
│   └── test_exhaustive.py  # 独立小域穷举预言机（不依赖求解器内部）
├── fixtures/
│   ├── build_fixtures.py   # 生成四份可复现夹具（确定性，无随机）
│   ├── run_fixtures.py     # 端到端驱动四份夹具
│   ├── test-keys.json      # 公开测试密钥（假密钥）
│   ├── gates.json          # 14 台假闸口与整数偏移区间
│   ├── fx1_wrong_clock.json
│   ├── fx2_lost_response.json
│   ├── fx3_out_of_order.json
│   ├── fx4_concurrent.json
│   └── fx_audit_cases.json
└── docs/
    └── SPEC.md             # 规范 JSON、信封、差分约束与判决的完整定义
```

## 3. 快速开始

所有命令都用 `-I`（隔离模式）运行，避免当前目录的同名模块污染。

```powershell
cd turnpass

# 1) 生成公开测试密钥（夹具已自带一份，可重新生成）
python -I run.py keygen --key-file fixtures\test-keys.json

# 2) 重建全部夹具（确定性，重复运行字节一致）
python -I fixtures\build_fixtures.py

# 3) 跑四份夹具的端到端驱动
python -I fixtures\run_fixtures.py

# 4) 跑全部单元测试（含独立穷举与双进程并发）
python -I run_tests.py

# 5) 对一个候选兑付做全解释审计
python -I run.py audit --key-file fixtures\test-keys.json `
    --in fixtures\fx1_wrong_clock.json
```

## 4. CLI 参考

输入默认从 stdin、输出默认到 stdout，均为 UTF-8 JSON；也可用 `--in/--out`
指定文件。被**拒绝**的兑付是 exit 0 的正常回执（`REJECTED` 是合法结论）；
请求冲突、未知票据等进程错误返回非零码与 `{"error": {...}}`。

| 命令 | 作用 | 关键参数 |
| --- | --- | --- |
| `keygen` | 生成测试密钥 | `--key-file` `--kid` |
| `issue` | 发票（一个写事务） | `--db --key-file --gates` |
| `reschedule` | 改期，引用前版签新票 | 同上 |
| `revoke` | 作废（不抹历史回执） | 同上 |
| `redeem` | 兑付/扫描核验 | 同上 |
| `audit` | 候选兑付的全解释审计 | `--key-file --in` |
| `verify` | 从日志包重建复核（失败 exit 3） | `--key-file --in` |
| `export` | 导出可独立复核的日志包 | `--db --key-file` |

### 请求示例

```json
// issue 请求
{"request_id":"req-1","ticket":{"ticket_id":"T1","session":"S-ALPHA",
 "purpose":"ENTRY","seq":1,"window_start":1000,"window_end":1010,
 "issued_at":990,"holder_id":"fake-person-0001"}}

// redeem 请求（时间全是模拟整数时钟）
{"request_id":"req-2","ticket_envelope_id":"env:...",
 "gate_id":"G10","observed_at":1005,"commit_at":1006}
```

## 5. 稳定请求 ID 与幂等语义

发票、改期、作废、兑付各有稳定 `request_id`。账本以
`(request_id, op)` 为主键：

* **同请求同内容**：重放原回执，返回字节完全一致的签名信封（`replayed:true`）；
* **同请求异内容**：返回 `REQUEST_CONFLICT`（exit 2），附历史与当前的
  请求内容指纹，账本不改动；
* 被拒绝的兑付也落回执，因此重复扫描永远拿到同一结论。

请求内容指纹 = `SHA256(canonical_json(请求去掉 request_id 后))`，
故请求 ID 本身不参与指纹。

## 6. 票据、改期与作废

票据绑定：场次 `session`、用途 `purpose`、票序 `seq`、有效窗口
`[window_start, window_end]`、签发代 `generation`。改期引用前版信封
（`replaces`）并签发新一代，代际必须连续、场次不可偷换；旧代标记为
`SUPERSEDED`，**旧票只能用于重放原有回执**，不能在新窗口兑付。

作废把存活票据置为 `REVOKED`；若票据已兑付，作废回执为 `REJECTED`
且原因 `ALREADY_REDEEMED_RECEIPT_KEPT`——**已合法兑付的历史回执绝不
因作废而消失**。

## 7. 审计引擎：接受 / 拒绝 / 两者均可

一个*解释*由以下要素构成，且必须同时成立：

1. 每台闸口选定一个全程不变的整数偏移 `offset ∈ [lo,hi]`（同一套偏移）；
2. 扫描真实时间 `t = observed_at − offset`；
3. 同闸口两次本地读数的先后与真实时间先后一致（读数相等则真实时间相等）；
4. 提交序硬规则：兑付早于本代签发事件、或作废已提交后才送达的，只能拒绝；
5. 被接受的扫描必须落在窗口内且处于该代存活期
   （`issued_at ≤ t < death_at`，death 为改期/作废时刻）；
6. 同一信封至多接受一次：真实时间最早且唯一的有效扫描获胜，平局或更晚者拒绝。

判决：

* `ACCEPT` —— 每个可行解释都接受（拒绝不可实现）；
* `REJECT` —— 每个可行解释都拒绝（接受不可实现）；
* `BOTH` —— 接受与拒绝各有可实现解释（两闸口同时扫描的歧义现场）；
* `INCONSISTENT_CASE` —— 基础约束出现负环，夹具自相矛盾。

### 为什么用差分约束而不是枚举

现场关系是 `t + offset = observed`。差分约束只能表达**差**，因此引擎把
偏移节点定义为**负偏移** `q = −offset`，于是 `t − q = observed` 成为
标准约束。窗口、存活期、同闸口先后、首兑保护都写成 `x_u − x_v ≤ w` 的
整数边，由全源 Bellman-Ford 判负环。偏移到十亿也只是大整数加法，
复杂度 `O(n²·m)` 与偏移域宽度无关——**禁止逐刻枚举**。

### 最短反例与可复算边界冲突

输出包含：

* `forcing_subset`：保持结论的最小记录子集（贪心删除得到的最短反例/见证）；
* `boundary_conflicts`：窗口类给出可行真实时间区间与要求区间、压界边；
  排序类给出负环上每条边的原始注释与权重，沿环求和为负即可手工复算；
* BOTH 同时给出 `accept_witness` 与 `reject_witness` 两套最小见证。

## 8. verify LOG：四层离线重建

`export` 导出的日志包不依赖数据库即可复核，全程只用记录里的模拟整数时间，
**不读取系统时钟，也不会用"现在"重算过去**：

1. **签名层**：票据与回执信封重新 HMAC 验签，回执按规范字节比对；
2. **版本层**：改期链连续、场次不可偷换、窗口/代际自洽；
3. **提交序层**：`commit_seq` 全局唯一递增，兑付不早于本代签发；
4. **回执层**：对每条兑付重建当时的 audit CASE 独立复算，结论必须与
   历史回执一致；已接受的历史回执必须仍然存在。

## 9. 四份可复现夹具

| 夹具 | 场景 | 预期 |
| --- | --- | --- |
| FX1 | 给错时钟但顺序仍确定（窄偏移区间锁死真实时间） | 候选 REJECT |
| FX2 | 提交后丢响应，凭请求 ID 重试 | 逐字节重放；异内容 REQUEST_CONFLICT |
| FX3 | 乱序到达（后发生的先提交） | BOTH，两套最小见证 |
| FX4 | 两个独立进程同票并发 + 作废/兑付争用 | 一接受一拒绝，历史回执保留，verify 通过 |

FX4 的"两个独立进程"在 `tests/test_ledger.py::TestConcurrentProcesses`
中用 `subprocess` 真实复现：两个 Python 进程同时连同一个 SQLite 文件，
`BEGIN IMMEDIATE` 锁保证恰好一个 ACCEPTED、一个 REJECTED。

## 10. 独立小域穷举

`tests/test_exhaustive.py` **刻意不导入求解器内部**，只用朴素整数枚举
（枚举每个偏移、按文档规则逐条判定）作为预言机，与审计引擎的结论逐一
对照。它在开发中实际抓出并修正了首兑保护的方向错误、平局处理和无效
分支剪枝缺陷——这是独立验证的意义所在。

## 11. 设计边界与约定

* 时间一律为整数；窗口为闭区间；存活期上界为严格小于（整数化为 `death−1`）。
* 账本以提交序作为最终裁决：存在接受解释（含 BOTH）时先抢到写锁的事务
  接受；全解释拒绝才拒绝。审计的 BOTH 表达"现场有歧义"，账本的单一结论
  表达"锁决定了合法先后"，两者并不矛盾。
* 所有密钥都是公开假密钥，仅用于离线演练，不可用于任何真实系统。
