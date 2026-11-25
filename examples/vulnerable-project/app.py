"""Código propositalmente inseguro para o teste manual do vulnerwise.

Não execute. Serve para demonstrar o "uso provável" (imports dos pacotes afetados)
e os achados do Bandit (--bandit).
"""

import pickle
import subprocess

import jinja2
import requests
import yaml
from PIL import Image

API_TOKEN = "token-de-exemplo-nao-use"


def carregar_config(dados: bytes) -> object:
    return yaml.load(dados)  # inseguro: yaml.load sem SafeLoader


def restaurar(dados: bytes) -> object:
    return pickle.loads(dados)  # inseguro: desserialização de dados não confiáveis


def executar(comando: str) -> None:
    subprocess.run(comando, shell=True)  # inseguro: shell=True


def calcular(expressao: str) -> object:
    return eval(expressao)  # inseguro: eval


def renderizar(modelo: str) -> str:
    return jinja2.Template(modelo).render()


def baixar(url: str) -> bytes:
    return requests.get(url, timeout=10).content


def miniatura(caminho: str) -> None:
    Image.open(caminho).thumbnail((64, 64))
