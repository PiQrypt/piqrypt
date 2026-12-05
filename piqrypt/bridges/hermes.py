# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.hermes under piqrypt.bridges.hermes."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.hermes")
