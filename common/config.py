import os
from typing import Any

import yaml

class Config:
    def __init__(self, path: str) -> None:
        if not os.path.exists(path):
            raise FileNotFoundError(f"File {path} not found")
        with open(path, encoding="utf-8") as file:
            self.config = yaml.safe_load(file)
        if not isinstance(self.config, dict):
            raise ValueError(f"File {path} is empty or not a YAML mapping of config keys")

    def __getattr__(self, attr_name: str) -> Any:  # noqa: ANN401 (YAML config value)
        if attr_name in self.config:
            return self.config[attr_name]
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{attr_name}'")
