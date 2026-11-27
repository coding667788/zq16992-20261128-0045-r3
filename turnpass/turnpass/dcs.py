# -*- coding: utf-8 -*-
"""整数差分约束系统（Difference Constraints），全源 Bellman-Ford。

约定每条约束写成 ``x_u - x_v <= w``（w 为整数），对应最短路图上的
有向边 ``v -> u``、权重 ``w``。节点 0 是常量零节点（x0=0，由
:meth:`bound` 加到每个变量上的双向边界边与零节点连通）。

关键建模约定（审计侧使用）：现场关系是 ``t + offset = observed``，
含加号、不是差分。因此审计把偏移节点定义为**负偏移**
``q = -offset``，于是 ``t - q = observed`` 成为标准差分约束，
偏移区间 ``[lo,hi]`` 映射为 ``q ∈ [-hi,-lo]``。

求解：

* 对每个源跑一次 Bellman-Ford 得到全源最短路矩阵 D；
* 任意隐含约束的最紧界 ``x_u-x_v <= c`` 即最短路 ``v -> u`` 的长度
  ``D[v][u]``；变量区间为 ``[-D[node][0], D[0][node]]``；
* 对角元 ``D[i][i] < 0`` 即负环，系统无整数解。负环由从节点沿前驱
  还原，并给出可手工复算的边权和。

闸口偏移可达十亿级、闸口最多 14 台：节点/边都是事件量级，
O(n²·m) 纯整数运算，不做任何逐刻枚举；整数权重保证可行即有整数解。
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["DiffSystem", "INF", "Edge"]

INF = 10**30  # 远大于任何十亿级时间量，算术仍保持精确整数


@dataclass(frozen=True)
class Edge:
    u: int
    v: int
    w: int
    note: str


def _single_source(
    adj: list[list[tuple[int, int, int]]], source: int, n: int
) -> tuple[list[int], list[int | None]]:
    """从 source 跑 Bellman-Ford，返回（距离, 前驱边 id）。"""
    dist = [INF] * n
    pred: list[int | None] = [None] * n
    dist[source] = 0
    for _ in range(n - 1):
        changed = False
        for v in range(n):
            if dist[v] == INF:
                continue
            for (u, w, edge_id) in adj[v]:
                cand = dist[v] + w
                if cand < dist[u]:
                    dist[u] = cand
                    pred[u] = edge_id
                    changed = True
        if not changed:
            break
    return dist, pred


class DiffSystem:
    def __init__(self) -> None:
        # 节点 0 固定为常量零节点：x_0 = 0
        self.names: list[str] = ["ZERO"]
        self.edges: list[Edge] = []
        self._index: dict[str, int] = {"ZERO": 0}
        self._solved = False
        self._feasible = False
        self._matrix: list[list[int]] = []
        self._pred_from_zero: list[int | None] = []
        self._infected: set[int] = set()
        # 每对节点保留一条最紧真实输入边，用于负环还原与边界报告
        self._edge_map: dict[tuple[int, int], Edge] = {}

    # -- 构图 ---------------------------------------------------------------

    def node(self, name: str) -> int:
        if name in self._index:
            return self._index[name]
        idx = len(self.names)
        self.names.append(name)
        self._index[name] = idx
        self._solved = False
        return idx

    def add_edge(self, u: int, v: int, w: int, note: str) -> None:
        """添加约束 x_u - x_v <= w（图边 v -> u，权重 w）。"""
        if not isinstance(w, int) or isinstance(w, bool):
            raise TypeError("差分约束权重必须是整数")
        edge = Edge(u, v, w, note)
        self.edges.append(edge)
        key = (u, v)
        old = self._edge_map.get(key)
        if old is None or w < old.w:
            self._edge_map[key] = edge
        self._solved = False

    def add_le(self, u: int, v: int, w: int, note: str) -> None:
        self.add_edge(u, v, w, note)

    def add_lt(self, u: int, v: int, w: int, note: str) -> None:
        """严格不等式 x_u - x_v < w（整数变量等价于 <= w-1）。"""
        self.add_edge(u, v, w - 1, note + "（严格不等，整数化 -1）")

    def bound(self, node: int, lo: int, hi: int, note: str) -> None:
        """限定 lo <= x_node <= hi。"""
        self.add_edge(node, 0, hi, f"{note}：上界 {hi}")
        self.add_edge(0, node, -lo, f"{note}：下界 {lo}")

    def fix(self, node: int, value: int, note: str) -> None:
        """把变量固定为精确整数（后台事件时间）。"""
        self.bound(node, value, value, note)

    # -- 求解 ---------------------------------------------------------------

    def _adjacency(self) -> list[list[tuple[int, int, int]]]:
        n = len(self.names)
        adj: list[list[tuple[int, int, int]]] = [[] for _ in range(n)]
        for edge_id, e in enumerate(self.edges):
            adj[e.v].append((e.u, e.w, edge_id))  # 图边 v -> u
        return adj

    def solve(self) -> bool:
        n = len(self.names)
        adj = self._adjacency()
        matrix: list[list[int]] = []
        for source in range(n):
            dist, pred = _single_source(adj, source, n)
            matrix.append(dist)
            if source == 0:
                self._pred_from_zero = pred
        self._matrix = matrix

        # 负环：再做 n 轮扩散，标记所有可达负环的节点（从零节点出发，
        # 而每个变量都有到零节点的双向边界边，故任何负环都可达）。
        dist0 = list(matrix[0])
        infected: set[int] = set()
        for _ in range(n):
            newly: set[int] = set()
            for v in range(n):
                if dist0[v] == INF:
                    continue
                for (u, w, _eid) in adj[v]:
                    if dist0[v] + w < dist0[u]:
                        dist0[u] = dist0[v] + w
                        newly.add(u)
            if not newly:
                break
            infected |= newly
        self._infected = infected
        self._solved = True
        self._feasible = not infected
        return self._feasible

    @property
    def feasible(self) -> bool:
        if not self._solved:
            raise RuntimeError("先调用 solve()")
        return self._feasible

    def bounds(self, node: int) -> tuple[int, int]:
        """可行系统中 x_node 的最紧整数区间 [lo, hi]。

        ``hi = D[0][node]``（x_node-x0 最紧上界）；
        ``lo = -D[node][0]``（x0-x_node 最紧上界取负）。
        """
        if not self._solved or not self._feasible:
            raise RuntimeError("系统未求解或不可行，无法给出区间")
        d0n = self._matrix[0][node]
        dn0 = self._matrix[node][0]
        if d0n == INF or dn0 == INF:
            raise RuntimeError(f"节点 {self.names[node]} 与零节点不连通")
        return -dn0, d0n

    def shortest(self, u: int, v: int) -> int | None:
        """x_u - x_v 的最紧上界，即最短路 v -> u 的长度 D[v][u]。"""
        if not self._feasible:
            return None
        val = self._matrix[v][u]
        return None if val == INF else val

    # -- 负环与冲突解释 ------------------------------------------------------

    def negative_cycles(self) -> list[list[Edge]]:
        """沿前驱还原负环（去重，只保留权重和确为负者）。"""
        if not self._solved:
            raise RuntimeError("先调用 solve()")
        cycles: list[list[Edge]] = []
        seen: set[tuple[int, ...]] = set()
        n = len(self.names)
        for start in sorted(self._infected):
            path_nodes = self._walk_cycle(start, n)
            key = tuple(sorted(path_nodes[:-1]))
            if key in seen:
                continue
            edge_path = self._edges_of_path(path_nodes)
            if sum(e.w for e in edge_path) >= 0:
                continue
            seen.add(key)
            cycles.append(edge_path)
        return cycles

    def _walk_cycle(self, start: int, n: int) -> list[int]:
        """从零源前驱链回到一个已访问节点，取出闭合环。"""
        seen_at: dict[int, int] = {}
        node = start
        order: list[int] = []
        for _ in range(n + 1):
            if node in seen_at:
                begin = seen_at[node]
                ring = order[begin:]
                return ring + [node]
            seen_at[node] = len(order)
            order.append(node)
            edge_id = self._pred_from_zero[node]
            if edge_id is None:
                return [node, node]
            node = self.edges[edge_id].v
        return [start, start]

    def _edges_of_path(self, nodes: list[int]) -> list[Edge]:
        out: list[Edge] = []
        for a, b in zip(nodes, nodes[1:]):
            # 前驱路径 b -> a，对应约束 x_a - x_b <= w
            direct = self._edge_map.get((a, b))
            if direct is not None:
                out.append(direct)
            else:
                out.append(Edge(a, b, 0, "（复合最短路，无单条输入边）"))
        return out

    def cycle_report(self) -> list[dict]:
        """负环的可复算报告：节点名、每条边的原始注释与权重。"""
        report = []
        for cycle in self.negative_cycles():
            report.append(
                {
                    "nodes": [self.names[e.u] for e in cycle]
                    + [self.names[cycle[-1].v]],
                    "edges": [
                        {
                            "from": self.names[e.u],
                            "to": self.names[e.v],
                            "weight": e.w,
                            "because": e.note,
                        }
                        for e in cycle
                    ],
                    "sum_weights": sum(e.w for e in cycle),
                }
            )
        return report

    def tight_window_edges(self, node: int) -> list[dict]:
        """找出压在某时间节点上的边界边（窗口冲突复算用）。"""
        lo, hi = self.bounds(node) if self.feasible else (None, None)
        rows = []
        for e in self.edges:
            if e.u == node and e.v == 0:
                rows.append({"side": "upper", "bound": e.w, "because": e.note})
            if e.u == 0 and e.v == node:
                rows.append({"side": "lower", "bound": -e.w, "because": e.note})
        if lo is not None:
            rows.append({"side": "achieved", "lower": lo, "upper": hi})
        return rows
