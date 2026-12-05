# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.mcp under piqrypt.bridges.mcp."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.mcp")
