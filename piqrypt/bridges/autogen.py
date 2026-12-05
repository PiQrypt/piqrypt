# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.autogen under piqrypt.bridges.autogen."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.autogen")
