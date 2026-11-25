"""Test root: keep __pycache__ out of the plugin directory."""

import sys

sys.dont_write_bytecode = True
