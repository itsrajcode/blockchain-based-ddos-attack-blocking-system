"""
detector/config_loader.py
Loads config.yaml once and exposes `cfg` dict to all modules.
"""
import os
import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CONFIG_PATH = os.path.join(_ROOT, "config.yaml")

with open(_CONFIG_PATH, "r") as _f:
    cfg: dict = yaml.safe_load(_f)
