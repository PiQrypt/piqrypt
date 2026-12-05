# SPDX-License-Identifier: Apache-2.0
"""Alias of bridges.crewai under piqrypt.bridges.crewai."""
import importlib
import sys

sys.modules[__name__] = importlib.import_module("bridges.crewai")
