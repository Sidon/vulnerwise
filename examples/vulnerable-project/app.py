"""Deliberately unsafe code for manual testing of vulnerwise.

Do not run it. It demonstrates "probable usage" (imports of affected packages)
and Bandit findings (--bandit).
"""

import pickle
import subprocess

import jinja2
import requests
import yaml
from PIL import Image

API_TOKEN = "example-token-do-not-use"


def load_config(data: bytes) -> object:
    return yaml.load(data)  # unsafe: yaml.load without SafeLoader


def restore(data: bytes) -> object:
    return pickle.loads(data)  # unsafe: deserializing untrusted data


def run(command: str) -> None:
    subprocess.run(command, shell=True)  # unsafe: shell=True


def compute(expression: str) -> object:
    return eval(expression)  # unsafe: eval


def render(template: str) -> str:
    return jinja2.Template(template).render()


def download(url: str) -> bytes:
    return requests.get(url, timeout=10).content


def thumbnail(path: str) -> None:
    Image.open(path).thumbnail((64, 64))
