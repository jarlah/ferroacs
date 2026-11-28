# ADR-0005: Group filters as a typed AST rendered to jsonpath

Status: accepted

## Decision
`GroupFilter` is a typed AST (`All(Vec<Cond>)`, `Cond{path, op, value: Text|Number|Null}`).
Groups AND their own conditions with every ancestor's. The AST renders to a SQL/JSON
path predicate string, bound as a **parameter**: `WHERE params @@ $1::jsonpath`. The SQL text
is static and checked by `sqlx::query!`; no string-built SQL. GIN `jsonb_path_ops` accelerates
it. In Rust, the same AST is evaluated directly against a `ParameterTree` (used during a
device session to decide group membership without a query). A proptest checks the two agree.

TEXT semantics: case-insensitive; `%` → `.*`, `_` → `.` for `=`/`!=` (via `like_regex` with
flag `"i"`). NUMBER: compare as numbers. Null: `= NULL` matches missing; `!= NULL` matches present.
