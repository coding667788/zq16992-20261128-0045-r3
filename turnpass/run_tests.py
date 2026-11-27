# -*- coding: utf-8 -*-
"""一键跑全部 unittest（隔离模式，结果与标准库 unittest 完全一致）。"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = loader.discover(
        start_dir=os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests"),
        pattern="test_*.py",
        top_level_dir=os.path.dirname(os.path.abspath(__file__)),
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
