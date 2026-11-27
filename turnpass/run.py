# -*- coding: utf-8 -*-
"""项目根运行器：在 Python 隔离模式（-I）下也能定位 turnpass 包。

用法（PowerShell）::

    python -I run.py keygen --key-file fixtures/test-keys.json ...

等价于 ``python -m turnpass.cli``，但不依赖 cwd 是否在 sys.path 中，
处理不受信夹具目录时推荐始终配合 -I 使用。
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from turnpass.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
