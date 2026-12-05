# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.ros under piqrypt.bridges.ros."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.ros")
