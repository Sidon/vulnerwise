import os

from setuptools import setup

REQS = [
    "django==3.2.5",
    "pillow>=8",
]

setup(
    name="demo",
    install_requires=REQS + [os.environ.get("X", "")],
    extras_require={
        "yaml": ["pyyaml==5.3"],
        "dyn": [f"x=={os.getpid()}"],
    },
)
