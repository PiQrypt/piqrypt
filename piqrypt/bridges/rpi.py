# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.rpi under piqrypt.bridges.rpi."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.rpi")
