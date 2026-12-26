# rls-callcheck

Find the `supabase-js` calls that your RLS policies will reject, **or silently ignore**, before your users do.

```
ERROR  example/app.ts:2  [authenticated] .insert().select() on notes: no SELECT policy: fails with 42501: .select() reads the new row back
ERROR  example/app.ts:3  [authenticated] .upsert() on profiles: no UPDATE policy: fails with 42501 when the row already exists
SILENT example/app.ts:4  [authenticated] .delete() on profiles: no DELETE policy: deletes 0 rows, with no error
```

Most RLS tools ask "what is too open?". This one asks "which calls in my app cannot work?".

## Use

```bash
pip install -r requirements.txt
export DATABASE_URL="postgresql://..."   # staging or local
python rls_callcheck.py ./src
python rls_callcheck.py ./src --role anon --role authenticated --format github
```

Exit code: `0` no problems found, `1` problems, `2` could not check.
Silence an intentional call with `// rls-callcheck-ignore` on the line above.

## Safety

It runs `SELECT` queries on the Postgres catalog in a read-only transaction. It never reads your table rows, sends nothing anywhere, and is one short file you can review yourself.

## How it is verified

`pytest` compares each prediction with what a real Postgres does, across every combination of SELECT / INSERT / UPDATE / DELETE policies and grants for eight call shapes (256 cases). The tests replay the equivalent SQL, not HTTP requests through PostgREST.

```bash
TEST_DATABASE_URL="postgresql://postgres@localhost:5432/postgres" pytest   # throwaway database
```

## What it does NOT do

- It checks that a permissive policy **exists** for the role, not that your row passes its expression. A clean run is not proof that a call works, and not a security audit.
- Restrictive policies, column-level grants, schema `USAGE`, views, RPC, Storage and Realtime are not checked.
- Only literal names (`.from('notes')`) in one chain are followed. A query built across several statements can be missed.
- Files that mention `service_role` are skipped. For admin clients imported from elsewhere, use `--exclude`.

## Related tools

For other questions, look at [rls-why](https://github.com/ahmadyoosuf/rls-why) (why a row was allowed or hidden), [pgrls](https://github.com/pgrls/pgrls) (policy linting and diffs) and [drydock](https://github.com/h-brooks/drydock) (access snapshots).

## License

MIT
