#!/usr/bin/env python3
"""rls-callcheck: find supabase-js calls that your RLS policies and grants will
reject, or silently turn into no-ops.

Reads your source files and the Postgres catalog. Never reads table rows."""
import argparse
import os
import re
import sys
from fnmatch import fnmatch
from pathlib import Path
from typing import NamedTuple

import psycopg

EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue"}
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "coverage", ".svelte-kit"}
OPS = {"select", "insert", "update", "delete", "upsert"}
STRING = r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`"""
TOKEN = re.compile(rf"({STRING})|(//[^\n]*|/\*.*?\*/)", re.S)
FROM = re.compile(r"\.\s*from\s*(?:<[^()]*?>)?\s*\(\s*(['\"`])(\w+)\1\s*\)")
SCHEMA = re.compile(r"\.\s*schema\s*\(\s*['\"](\w+)['\"]\s*\)\s*$")
METHOD = re.compile(r"\s*!?\??\.\s*(\w+)\s*(?:<[^()]*?>)?\s*(?=\()")
IGNORE = "rls-callcheck-ignore"


class Call(NamedTuple):
    line: int
    schema: str | None
    table: str
    op: str
    returning: bool
    ignore_duplicates: bool


def blank_comments(src):
    """Blank out comments, keeping strings and line numbers intact."""
    return TOKEN.sub(lambda m: m[1] or re.sub(r"[^\n]", " ", m[2]), src)


def close_paren(src, i):
    """src[i] is '('. Return the index just after its matching ')'."""
    string, depth = re.compile(STRING), 0
    while i < len(src):
        if m := string.match(src, i):
            i = m.end()
            continue
        depth += {"(": 1, ")": -1}.get(src[i], 0)
        i += 1
        if depth == 0:
            break
    return i


def calls(source):
    raw, src = source.split("\n"), blank_comments(source)
    for m in FROM.finditer(src):
        before = src[: m.start()].rstrip()
        if before.endswith((".storage", "Array", "Buffer")):
            continue
        methods, i = {}, m.end()
        while step := METHOD.match(src, i):
            i = close_paren(src, step.end())
            methods.setdefault(step[1], src[step.end() : i])
        op = next((name for name in methods if name in OPS), None)
        line = src.count("\n", 0, m.start()) + 1
        if not op or any(IGNORE in text for text in raw[max(line - 2, 0) : line]):
            continue
        schema = SCHEMA.search(before)
        yield Call(
            line,
            schema[1] if schema else None,
            m[2],
            op,
            op != "select" and "select" in methods,
            op == "upsert" and bool(re.search(r"ignoreDuplicates\s*:\s*true", methods[op])),
        )


def requirements(call):
    """[(command, level, what happens when no policy allows it)]"""
    fail, empty = "ERROR", "SILENT"
    if call.op == "select":
        return [("SELECT", empty, "returns no rows, with no error")]
    if call.op in ("update", "delete"):
        cmd = call.op.upper()
        return [
            (cmd, empty, f"{call.op}s 0 rows, with no error"),
            ("SELECT", empty, f"{call.op}s 0 rows: the filter cannot see any row"),
        ]
    need = [("INSERT", fail, "fails with 42501")]
    if call.op == "insert" and call.returning:
        need.append(("SELECT", fail, "fails with 42501: .select() reads the new row back"))
    if call.op == "upsert":
        need.append(("SELECT", fail, "fails with 42501, even for a new row"))
        if not call.ignore_duplicates:
            need.append(("UPDATE", fail, "fails with 42501 when the row already exists"))
    return need


def analyse(cur, role, schema, call):
    """Return [(level, reason)] for one call made as one database role."""
    schema = call.schema or schema
    cur.execute(
        "select c.oid, c.relkind, c.relrowsecurity from pg_class c "
        "join pg_namespace n on n.oid = c.relnamespace "
        "where n.nspname = %s and c.relname = %s",
        (schema, call.table),
    )
    rel = cur.fetchone()
    if not rel:
        return [("ERROR", f"table {schema}.{call.table} not found in this database")]
    oid, kind, rls = rel
    if kind not in ("r", "p", "f"):
        return []  # views are not checked, see README
    cur.execute(
        "select p.cmd from pg_policies p where p.schemaname = %s and p.tablename = %s "
        "and p.permissive = 'PERMISSIVE' and exists (select 1 from unnest(p.roles) r "
        "where case when r = 'public' then true else pg_has_role(%s, r, 'USAGE') end)",
        (schema, call.table, role),
    )
    allowed = {row[0] for row in cur.fetchall()}
    findings = []
    for cmd, level, effect in requirements(call):
        check = "has_table_privilege" if cmd == "DELETE" else "has_any_column_privilege"
        cur.execute(f"select {check}(%s, %s::oid, %s)", (role, oid, cmd))
        if not cur.fetchone()[0]:
            findings.append(("ERROR", f"no {cmd} GRANT: fails with 42501 permission denied"))
        elif rls and not allowed & {cmd, "ALL"}:
            findings.append((level, f"no {cmd} policy: {effect}"))
    return findings


def source_files(root, exclude):
    if root.is_file():
        yield root
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(folder, name)
            relative = path.relative_to(root).as_posix()
            if path.suffix in EXTS and not any(fnmatch(relative, g) for g in exclude):
                yield path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path", type=Path, help="source file or folder")
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"))
    ap.add_argument("--role", action="append", help="default: authenticated (repeatable)")
    ap.add_argument("--schema", default="public")
    ap.add_argument("--exclude", action="append", default=[], help="glob (repeatable)")
    ap.add_argument("--format", choices=["text", "github"], default="text")
    args = ap.parse_args(argv)
    if not args.dsn:
        ap.error("set DATABASE_URL or pass --dsn")
    if not args.path.exists():
        ap.error(f"{args.path} does not exist")

    checked = problems = skipped = 0
    try:
        with psycopg.connect(args.dsn, client_encoding="utf8") as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                for path in source_files(args.path, args.exclude):
                    source = path.read_text(encoding="utf-8", errors="replace")
                    if re.search("service_role", source, re.I):
                        skipped += 1  # this key bypasses RLS
                        continue
                    for call in calls(source):
                        checked += 1
                        chain = f".{call.op}()" + (".select()" if call.returning else "")
                        for role in args.role or ["authenticated"]:
                            for level, why in analyse(cur, role, args.schema, call):
                                problems += 1
                                what = f"[{role}] {chain} on {call.table}: {why}"
                                if args.format == "github":
                                    print(f"::error file={path.as_posix()},line={call.line}::{what}")
                                else:
                                    print(f"{level:<6} {path.as_posix()}:{call.line}  {what}")
    except psycopg.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 2
    print(f"\n{checked} calls checked, {problems} problems, {skipped} service_role files skipped")
    if not checked:
        print("nothing was checked, so this is not a pass", file=sys.stderr)
        return 2
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
