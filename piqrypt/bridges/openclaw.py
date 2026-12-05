# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.openclaw under piqrypt.bridges.openclaw."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.openclaw")
