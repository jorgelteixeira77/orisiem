"""Avaliador de condicoes estilo Sigma - parser recursivo, sem eval()."""
from __future__ import annotations

import fnmatch
import re
from typing import Mapping

from ..errors import RuleError

_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_.*\-]+")
MAX_TOKENS = 512


class _Parser:
    """Descida recursiva sobre a condicao: or -> and -> not -> atomo."""

    def __init__(self, tokens: list[str], results: Mapping[str, bool]):
        self.tokens = tokens
        self.results = results
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def parse(self) -> bool:
        value = self.parse_or()
        if self.pos != len(self.tokens):
            raise RuleError(f"tokens excedentes na condicao: {' '.join(self.tokens[self.pos:])}")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while (self.peek() or "").lower() == "or":
            self.take()
            value = self.parse_and() or value
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while (self.peek() or "").lower() == "and":
            self.take()
            value = self.parse_not() and value
        return value

    def parse_not(self) -> bool:
        if (self.peek() or "").lower() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        token = self.peek()
        if token is None:
            raise RuleError("condicao incompleta")
        if token == "(":
            self.take()
            value = self.parse_or()
            if self.peek() != ")":
                raise RuleError("parentese nao fechado na condicao")
            self.take()
            return value
        low = token.lower()
        if low in ("1", "all"):
            self.take()
            if (self.peek() or "").lower() != "of":
                raise RuleError("esperado 'of' na condicao")
            self.take()
            pattern = self.take() if self.peek() else ""
            if pattern.lower() == "them":
                names = list(self.results)
            else:
                names = [n for n in self.results if fnmatch.fnmatchcase(n, pattern)]
            if not names:
                raise RuleError(f"nenhuma selecao casa com {pattern!r}")
            hits = [bool(self.results[n]) for n in names]
            return any(hits) if low == "1" else all(hits)
        self.take()
        if token not in self.results:
            raise RuleError(f"selecao desconhecida na condicao: {token}")
        return bool(self.results[token])


def evaluate(expression: str, results: Mapping[str, bool]) -> bool:
    """Avalia a expressao booleana sobre o mapa de selecoes."""
    tokens = _TOKEN.findall(expression or "")
    if not tokens:
        raise RuleError("condicao vazia")
    if len(tokens) > MAX_TOKENS:
        raise RuleError(f"condicao longa demais ({len(tokens)} tokens)")
    return _Parser(tokens, results).parse()
