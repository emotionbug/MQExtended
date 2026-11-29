# AWS IoT rule SQL

MQExtended evaluates rules against the original MQTT or REST publication. The `FROM` filter uses MQTT topic matching. You can omit `FROM` for Basic Ingest-only rules. A publish to `$aws/rules/<rule>/<suffix>` selects only the named rule, and `topic()` sees the suffix without the Basic Ingest prefix. The `WHERE` condition and action substitutions read the original message, not aliases or values produced by `SELECT`. Nothing in SQL performs network or filesystem I/O.

Specify `awsIotSqlVersion: "2016-03-23"` for array and object literals and the v2 functions listed below. If omitted, AWS CLI and SDK requests use `2015-10-08`. MQExtended rejects `beta` and unknown versions.

```sql
SELECT *, round(sensor.temperature) AS metrics.rounded,
       CASE sensor.mode WHEN 'normal' THEN 'ok' ELSE 'check' END AS status,
       topic(2) AS device, timestamp() AS observed_at
FROM 'devices/+/reading'
WHERE NOT isUndefined(sensor.temperature) AND sensor.mode IN ['normal', 'test']
```

## Supported expressions

- Select the original message with `SELECT *` or `SELECT VALUE *`. This preserves its bytes, including non-JSON payloads. `SELECT *, x AS alias` merges fields into a JSON object; `SELECT * AS original` nests the original JSON under a field. `SELECT VALUE x` emits a single JSON value; arrays at the top level require v2.
- Use case-sensitive property names (`sensor.temperature`), zero-based array indexing (`readings[0]`), or `get(object, 'non-identifier-key')`. `get` also reads a character from a string or an array element by zero-based index. Computed fields and nested properties need an `AS` alias in a projection list. Dot-separated aliases build nested output objects.
- Use single-quoted strings with doubled single quotes, double-quoted strings with JSON escaping, numbers, booleans, and `NULL`. V2 also supports array literals (`[n, 2]`) and object literals (`{'reading': n}`). Absence or incompatible operands usually result in `Undefined`, which is omitted from object fields and serialized as `null` in array literals. A `WHERE` result must be true to fire; case-insensitive strings `"true"` and `"false"` are accepted as booleans.
- Combine expressions with `NOT`, `AND`, `OR`, `=`, `<>` (or `!=`), `<`, `<=`, `>`, `>=`, `IN`, `NOT IN`, `IS [NOT] NULL`, `IS [NOT] UNDEFINED`, unary minus, `+`, `-`, `*`, `/`, and `%`. The right operand of `IN` is an array, not an ANSI SQL subquery or tuple. `+` concatenates if either argument is a string; otherwise both operands must be numeric. Integer division truncates toward zero. Numeric operations use bounded JSON integers and binary64 decimals, not AWS's full 34-digit decimal range. Comparisons do not round an integer to binary64 before comparing it to a decimal.
- Use `CASE value WHEN x THEN y ... [ELSE z] END` or `CASE WHEN condition THEN y ... [ELSE z] END`. The first matching branch wins. An undefined simple selector or no match without `ELSE` produces `Undefined`.
- `CAST(value AS type)` accepts `STRING`, `NVARCHAR`, `TEXT`, `NTEXT`, `VARCHAR`, `INT`, `INTEGER`, and `DOUBLE` in both versions; v2 additionally accepts `DECIMAL`, `BOOL`, and `BOOLEAN`. V2 normalizes whole decimal expression results to integers when exactly representable. Incompatible casts return `Undefined`.

## Supported built-ins

| Purpose | Both versions | V2 only |
| --- | --- | --- |
| Publish metadata | `topic()`, `topic(n)` (1-based), `clientid()`, `accountid()` (the rule owner's account, not a payload field), `timestamp()` (replicated processing time in milliseconds), `sql_version()` | |
| Properties and defaults | `get`, `nanvl` | `get_or_default`, `isNull`, `isUndefined` |
| Text and arrays | `chr`, `concat`, `endswith`, `lower`, `lpad`, `ltrim`, `replace`, `rpad`, `rtrim`, `startswith`, `substring`, `trim`, `upper` | `indexof`, `length`, `numbytes` |
| Regex | `regexp_matches`, `regexp_substr`, `regexp_replace` | |
| Numbers | `abs`, `acos`, `asin`, `atan`, `atan2`, `bitand`, `bitor`, `bitxor`, `ceil`, `cos`, `cosh`, `exp`, `floor`, `ln`, `log` (base 10), `mod`, `power`, `remainder`, `round`, `sign`, `sin`, `sinh`, `sqrt`, `tan`, `tanh` | |
| Hashes and encoding | `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512` | `encode(value, 'base64')`, `decode(value, 'base64')` |

`substring(value, start[, end])` is zero-based, with an exclusive end and bounds clipped to the string. String indices count Unicode characters; `numbytes` counts UTF-8 bytes. Use v2 `encode(*, 'base64')` to put raw bytes into a JSON-compatible string. `decode` accepts base64 text that decodes to UTF-8; a decoded JSON value can be queried by property, other UTF-8 is returned as a string, and invalid data returns `NULL`.

Regex functions search anywhere in the input. `regexp_substr` returns the first match; `regexp_replace` replaces every match and accepts numbered capture groups (`$1`, `$2`, …). Invalid patterns, invalid capture references and a missing substring yield `Undefined`. The regex engine does not support lookaround or pattern backreferences. Patterns are limited to 256 bytes and 32 KiB of compiled program; replacement templates to 1 KiB. Literal patterns compile once per parsed rule. Dynamic compilation and matching count against the publication's work budget.

## Limits and exclusions

MQExtended rejects unsupported SQL when creating or replacing a rule. This includes `SET`, `EXISTS` and other subqueries, and functions outside the table. In particular, SQL cannot fetch resources or secrets (`aws_lambda`, `get_dynamodb`, `get_registry_data`, `get_thing_shadow`, `get_secret`, or `decode(..., 'proto', ...)`). External connector actions are separate from SQL. Random or unreplicated request data is unavailable (`rand`, `newuuid`, `traceid`, `principal`, `sourceip`, `get_mqtt_property`, and `get_user_properties`).

The parser limits a statement to 4 KiB and bounds token count and nesting. Evaluation charges a shared per-publication work budget for SQL and substitutions, limits applicable inputs, intermediate strings and materialized payloads to 128 KiB, and admits at most 64 outputs totaling 1 MiB per publication. Budget exhaustion rejects that publication's rule effects as a unit; a nonmatching condition is not an error. Republish does not reevaluate rules.
