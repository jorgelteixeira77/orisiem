#!/usr/bin/env python3
"""Gera índice da documentação e referência pública do código ORI SIEM.

Uso:
    python3 scripts/generate_docs_index.py [--check]

Sem ``--check``, escreve ``docs/indice.md`` e
``docs/referencia-codigo.md``. Com ``--check``, apenas informa se os
arquivos gerados estão atualizados (código de saída 1 se não estiverem).
A geração é determinística, offline e usa somente a biblioteca padrão:
lê títulos Markdown e, via AST, docstrings/assinaturas públicas Python.
Nenhum módulo do projeto é importado ou executado.
"""
from __future__ import annotations

import argparse
import ast
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
GENERATED = {"indice.md", "referencia-codigo.md"}
CODE_ROOTS = ("src", "backend", "scripts", "tests")


def _title(path: Path) -> str:
    """Retorna o primeiro título H1 de um Markdown, ou o nome do arquivo."""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return path.stem.replace("-", " ").title()


def _first_line(text: str | None) -> str:
    """Resume uma docstring em sua primeira linha não vazia."""
    if not text:
        return ""
    for line in text.strip().splitlines():
        if line.strip():
            return line.strip()
    return ""


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Reconstrói uma assinatura legível sem executar o código."""
    args = []
    positional = [*node.args.posonlyargs, *node.args.args]
    defaults = [None] * (len(positional) - len(node.args.defaults)) + list(node.args.defaults)
    for arg, default in zip(positional, defaults):
        item = arg.arg
        if arg.annotation is not None:
            item += f": {ast.unparse(arg.annotation)}"
        if default is not None:
            item += f" = {ast.unparse(default)}"
        args.append(item)
    if node.args.vararg:
        args.append(f"*{node.args.vararg.arg}")
    elif node.args.kwonlyargs:
        args.append("*")
    for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
        item = arg.arg
        if arg.annotation is not None:
            item += f": {ast.unparse(arg.annotation)}"
        if default is not None:
            item += f" = {ast.unparse(default)}"
        args.append(item)
    if node.args.kwarg:
        args.append(f"**{node.args.kwarg.arg}")
    result = f"{node.name}({', '.join(args)})"
    if node.returns is not None:
        result += f" -> {ast.unparse(node.returns)}"
    return result


def _public_defs(tree: ast.Module) -> list[tuple[str, str, str]]:
    """Lista classes/funções públicas de topo e métodos públicos."""
    rows: list[tuple[str, str, str]] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            rows.append((node.name, "classe", _first_line(ast.get_docstring(node))))
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and not child.name.startswith("_"):
                    rows.append((f"{node.name}.{_signature(child)}", "método", _first_line(ast.get_docstring(child))))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            rows.append((_signature(node), "função", _first_line(ast.get_docstring(node))))
    return rows


def build_index() -> str:
    """Monta ``docs/indice.md`` a partir dos Markdown existentes."""
    lines = [
        "# Índice da documentação ORI SIEM",
        "",
        "> Arquivo gerado por `scripts/generate_docs_index.py`. Não edite manualmente;",
        "> altere os documentos de origem e regenere.",
        "",
        "## Documentos",
        "",
    ]
    docs = sorted(p for p in DOCS.glob("*.md") if p.name not in GENERATED)
    for path in docs:
        lines.append(f"- [{_title(path)}]({path.name}) — `{path.name}`")
    lines += [
        "- [Referência do código](referencia-codigo.md) — módulos, classes e funções públicas gerados por AST.",
        "",
        "## Documentos da raiz e pacotes",
        "",
    ]
    extra = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md",
             ROOT / "CHANGELOG.md", ROOT / "frontend/dashboard/README.md"]
    extra += sorted((ROOT / "src").glob("*/README.md"))
    for path in extra:
        if path.exists():
            rel = Path(os.path.relpath(path, DOCS)).as_posix()
            lines.append(f"- [{_title(path)}]({rel}) — `{path.relative_to(ROOT).as_posix()}`")
    lines.append("")
    return "\n".join(lines)


def build_reference() -> str:
    """Monta ``docs/referencia-codigo.md`` a partir das docstrings."""
    lines = [
        "# Referência do código ORI SIEM",
        "",
        "> Arquivo gerado por `scripts/generate_docs_index.py` via AST, sem importar",
        "> nem executar o projeto. Mostra somente API pública de topo e métodos",
        "> públicos; detalhes internos ficam nas docstrings e nos guias por módulo.",
        "",
    ]
    for root_name in CODE_ROOTS:
        root = ROOT / root_name
        if not root.exists():
            continue
        lines += [f"## `{root_name}/`", ""]
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = path.relative_to(ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            summary = _first_line(ast.get_docstring(tree)) or "Sem docstring de módulo."
            lines += [f"### `{rel}`", "", summary, ""]
            rows = _public_defs(tree)
            if rows:
                lines += ["| Símbolo | Tipo | Descrição |", "|---|---|---|"]
                for symbol, kind, desc in rows:
                    symbol = symbol.replace("|", "\\|")
                    desc = desc.replace("|", "\\|") or "—"
                    lines.append(f"| `{symbol}` | {kind} | {desc} |")
                lines.append("")
            else:
                lines += ["Sem símbolos públicos de topo.", ""]
    return "\n".join(lines)


def main() -> int:
    """Gera ou confere os arquivos de índice/referência."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="não escreve; falha se desatualizado")
    args = parser.parse_args()
    outputs = {DOCS / "indice.md": build_index(), DOCS / "referencia-codigo.md": build_reference()}
    stale = []
    for path, content in outputs.items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != content:
            stale.append(path.relative_to(ROOT).as_posix())
            if not args.check:
                path.write_text(content, encoding="utf-8")
    if args.check and stale:
        print("Desatualizado:", ", ".join(stale))
        return 1
    print("Atualizado:" if stale else "Já atualizado:", ", ".join(stale) if stale else "docs/indice.md, docs/referencia-codigo.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
