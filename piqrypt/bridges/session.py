# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.session under piqrypt.bridges.session."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.session")
