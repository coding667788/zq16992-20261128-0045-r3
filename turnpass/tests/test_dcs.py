# -*- coding: utf-8 -*-
"""差分约束求解器测试：区间、等式、负环、十亿级整数、14 变量规模。"""

import unittest

from turnpass.dcs import INF, DiffSystem


class TestDiffSystem(unittest.TestCase):
    def test_simple_bounds(self):
        d = DiffSystem()
        x = d.node("x")
        d.bound(x, 1000, 1010, "窗口")
        self.assertTrue(d.solve())
        self.assertEqual(d.bounds(x), (1000, 1010))

    def test_equality_via_negated_offset(self):
        # q=-offset∈[-2,2]，t=observed+q，observed=1020
        d = DiffSystem()
        q = d.node("q")
        t = d.node("t")
        d.bound(q, -2, 2, "负偏移")
        d.add_edge(t, q, 1020, "t-q<=obs")
        d.add_edge(q, t, -1020, "q-t<=-obs")
        self.assertTrue(d.solve())
        self.assertEqual(d.bounds(q), (-2, 2))
        self.assertEqual(d.bounds(t), (1018, 1022))

    def test_window_violation_is_negative_cycle(self):
        d = DiffSystem()
        q = d.node("q")
        t = d.node("t")
        d.bound(q, -2, 2, "q")
        d.add_edge(t, q, 1020, "eq1")
        d.add_edge(q, t, -1020, "eq2")
        d.add_edge(0, t, -1000, "ws")  # t >= 1000
        d.add_edge(t, 0, 1010, "we")  # t <= 1010
        self.assertFalse(d.solve())
        report = d.cycle_report()
        self.assertTrue(report)
        self.assertLess(report[0]["sum_weights"], 0)
        # 报告必须带可复算注释
        self.assertTrue(all("because" in e for e in report[0]["edges"]))

    def test_ordering_negative_cycle(self):
        d = DiffSystem()
        x = d.node("x")
        y = d.node("y")
        d.bound(x, 0, 5, "x")
        d.bound(y, 0, 5, "y")
        d.add_edge(x, y, -2, "x-y<=-2")
        d.add_edge(y, x, -2, "y-x<=-2")
        self.assertFalse(d.solve())
        self.assertTrue(d.negative_cycles())

    def test_billion_scale_no_enumeration(self):
        # 十亿级偏移：直接 O(n·m) 出结果，不能依赖枚举
        d = DiffSystem()
        q = d.node("q")
        t = d.node("t")
        d.bound(q, -10**9, 10**9, "宽偏移")
        d.add_edge(t, q, 5_000_000_000, "eq1")
        d.add_edge(q, t, -5_000_000_000, "eq2")
        self.assertTrue(d.solve())
        lo, hi = d.bounds(t)
        self.assertEqual(lo, 5_000_000_000 - 10**9)
        self.assertEqual(hi, 5_000_000_000 + 10**9)

    def test_fourteen_gates_scale(self):
        d = DiffSystem()
        qs = [d.node(f"q{i}") for i in range(14)]
        ts = [d.node(f"t{i}") for i in range(14)]
        for i in range(14):
            d.bound(qs[i], -100, 100, f"gate{i}")
            d.add_edge(ts[i], qs[i], 1000 + i, "eq-a")
            d.add_edge(qs[i], ts[i], -(1000 + i), "eq-b")
        self.assertTrue(d.solve())
        for i in range(14):
            lo, hi = d.bounds(ts[i])
            self.assertEqual((lo, hi), (1000 + i - 100, 1000 + i + 100))

    def test_shortest_upper_bound(self):
        d = DiffSystem()
        x = d.node("x")
        y = d.node("y")
        d.bound(x, 0, 10, "x")
        d.bound(y, 0, 10, "y")
        d.add_edge(x, y, 3, "x-y<=3")
        self.assertTrue(d.solve())
        self.assertEqual(d.shortest(x, y), 3)

    def test_strict_inequality_integerized(self):
        d = DiffSystem()
        x = d.node("x")
        d.bound(x, 0, 10, "x")
        d.add_lt(0, x, 0, "0 < x 不成立")  # x > 0 的反向：0-x < 0
        # 0 - x <= -1 => x >= 1，与 x>=0 不冲突，这里构造真冲突
        e = DiffSystem()
        z = e.node("z")
        e.fix(z, 5, "z=5")
        e.add_lt(z, 0, 5, "z<5 与 z=5 冲突")  # z <= 4
        self.assertFalse(e.solve())

    def test_bounds_before_solve_raises(self):
        d = DiffSystem()
        d.node("x")
        with self.assertRaises(RuntimeError):
            d.bounds(0)

    def test_inf_constant(self):
        self.assertGreater(INF, 10**18)


if __name__ == "__main__":
    unittest.main()
