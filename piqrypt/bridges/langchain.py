# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.langchain under piqrypt.bridges.langchain."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.langchain")
