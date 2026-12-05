# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.ollama under piqrypt.bridges.ollama."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.ollama")
