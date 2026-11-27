---
name: turnpass-project
description: turnpass 离线演练票据核验/账本工具的关键建模约束与项目位置
metadata:
  type: project
---

turnpass 是位于 `D:\Zhongqiang-20261128-9laylcgn\zq16992-20261128-0045-r3-work\turnpass\` 的离线演练票据核验与 SQLite 账本工具（Windows Python 3.12 标准库，无第三方依赖）。

非显性关键约束（改代码时容易踩坑）：

- 差分约束只能表达"差" `x_u-x_v<=w`，而现场关系是 `t+offset=observed`（含加号）。必须把偏移节点定义为**负偏移 q=-offset**，才能写成 `t-q=observed`。直接编 `t-offset` 会得到完全错误的区间，这个 bug 曾让穷举测试抓到十多个失败。
- 求解器用全源 Bellman-Ford（`turnpass/dcs.py`），不是 Floyd-Warshall；负环=对角距离为负。偏移可达 10^9、闸口≤14，禁止逐刻枚举。
- 首兑保护是析取约束（竞争扫描"无效"或"严格更晚"二选一），用 `audit.accept_feasible` 的分支定界处理；平局（真实时间相等）候选必须拒绝，边权用 -1 严格化。
- 同信封才竞争双花；改期旧代在 death_at（改期/作废时刻）死亡，存活期是严格 `t < death_at`（整数化为 death-1）。
- `tests/test_exhaustive.py` 是**独立暴力枚举预言机**，刻意不依赖求解器内部，是正确性的最终保障；改动 audit/dcs 后必须跑 `python -I run_tests.py`（56 测试，含 subprocess 双进程并发）。
- 所有运行用 `python -I`（隔离模式，cwd 不在 sys.path），通过根目录 `run.py`/`run_tests.py` 注入包路径。工具从不读系统时钟，时间全是模拟整数。
