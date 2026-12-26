"""Every prediction is compared with what a real Postgres does.
Each case runs inside one transaction that is rolled back."""
import itertools
import os

import psycopg
import pytest

from rls_callcheck import analyse, calls

DSN = os.environ.get("TEST_DATABASE_URL")
CMDS = ["SELECT", "INSERT", "UPDATE", "DELETE"]
POLICY_SETS = [s for n in range(5) for s in itertools.combinations(CMDS, n)]
RANK = {"OK": 0, "SILENT": 1, "ERROR": 2}

INS = "insert into s.t values ({id}, 'x')"
UPSERT = INS + " on conflict (id) do update set id = excluded.id, body = excluded.body"
SKIP_DUP = INS + " on conflict (id) do nothing"
# name: (supabase-js chain, SQL statements it can turn into)
VARIANTS = {
    "select": ("select('*')", ["select * from s.t"]),
    "insert": ("insert(row)", [INS.format(id=2)]),
    "insert_select": ("insert(row).select()", [INS.format(id=2) + " returning *"]),
    "update": ("update(row).eq('id', 1)", ["update s.t set body = 'y' where id = 1"]),
    "update_select": ("update(row).eq('id', 1).select()",
                      ["update s.t set body = 'y' where id = 1 returning *"]),
    "delete": ("delete().eq('id', 1)", ["delete from s.t where id = 1"]),
    "upsert": ("upsert(row)", [UPSERT.format(id=1), UPSERT.format(id=2)]),
    "upsert_ignore": ("upsert(row, { ignoreDuplicates: true })",
                      [SKIP_DUP.format(id=1), SKIP_DUP.format(id=2)]),
}


def reality(cur, statement):
    cur.execute("savepoint sp")
    cur.execute("set local role authenticated")
    try:
        cur.execute(statement)
        silent = cur.rowcount == 0 and "do nothing" not in statement
        return "SILENT" if silent else "OK"
    except psycopg.errors.InsufficientPrivilege:
        return "ERROR"
    finally:
        cur.execute("rollback to savepoint sp")


@pytest.mark.skipif(not DSN, reason="set TEST_DATABASE_URL (a throwaway database)")
@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize("subset", POLICY_SETS, ids=lambda p: "+".join(p) or "none")
@pytest.mark.parametrize("vary", ["policies", "grants"])
def test_matches_postgres(vary, subset, variant):
    policies = subset if vary == "policies" else CMDS
    grants = subset if vary == "grants" else CMDS
    chain, statements = VARIANTS[variant]
    conn = psycopg.connect(DSN, client_encoding="utf8")
    try:
        cur = conn.cursor()
        cur.execute("select 1 from pg_roles where rolname = 'authenticated'")
        if not cur.fetchone():
            cur.execute("create role authenticated")
        cur.execute("create schema s; grant usage on schema s to authenticated")
        cur.execute("create table s.t (id int primary key, body text)")
        cur.execute("insert into s.t values (1, 'a')")
        for cmd in grants:
            cur.execute(f"grant {cmd} on s.t to authenticated")
        cur.execute("alter table s.t enable row level security")
        for cmd in policies:
            clause = {"SELECT": "using (true)", "DELETE": "using (true)",
                      "INSERT": "with check (true)",
                      "UPDATE": "using (true) with check (true)"}[cmd]
            cur.execute(f"create policy p_{cmd} on s.t for {cmd} to authenticated {clause}")
        call = next(calls(f"sb.from('t').{chain}"))
        predicted = max((lv for lv, _ in analyse(cur, "authenticated", "s", call)),
                        key=RANK.get, default="OK")
        actual = max((reality(cur, q) for q in statements), key=RANK.get)
        assert predicted == actual
    finally:
        conn.rollback()
        conn.close()


def test_parser():
    source = """
    // supabase.from('commented').delete()
    Array.from('abc'); supabase.storage.from('avatars').update(path, file)
    await supabase
      .from('notes')
      .insert({ title: 'a ) tricky // string' })
      .select()
    // rls-callcheck-ignore
    await supabase.from('skipped').delete()
    await supabase.schema('private').from('keys').select('*')
    """
    found = [(c.line, c.schema, c.table, c.op, c.returning) for c in calls(source)]
    assert found == [(5, None, "notes", "insert", True),
                     (10, "private", "keys", "select", False)]
