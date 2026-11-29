use serde_json::json;

use super::*;

fn project(sql: &str, version: Version, payload: &[u8]) -> Option<Vec<u8>> {
    let query = Query::parse(sql, version).unwrap_or_else(|err| panic!("{sql}: {err}"));
    let payload = Payload::new(payload);
    let input = Input {
        payload: &payload,
        topic: "in/room",
        account: "123456789012",
        client_id: "client-1",
        now: 49,
        version,
    };
    query
        .project(&input)
        .unwrap_or_else(|_| panic!("{sql}: oversized projection"))
        .map(Cow::into_owned)
}

fn assert_projection(sql: &str, version: Version, payload: &[u8], value: Value) {
    let bytes = project(sql, version, payload).expect("query should fire");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        value,
        "{sql}"
    );
}

#[test]
fn square_root_uses_numeric_strings_and_omits_undefined_results() {
    let sql = "SELECT sqrt(n) AS root, sqrt(-1) AS invalid, sqrt(true) AS not_numeric, sqrt(missing) AS absent";
    assert_projection(sql, Version::V1, br#"{"n":"12.25"}"#, json!({"root":3.5}));
    assert_projection(sql, Version::V2, br#"{"n":9}"#, json!({"root":3}));
}

#[test]
fn math_uses_aws_argument_order_radical_domain_and_logarithm_bases() {
    let sql = "SELECT round(atan2(y, x) * 1000) AS angle, log(100) AS base10, ln(1) AS natural, \
               power('2', x) AS power, acos(2) AS imaginary, exp(1000) AS overflow, sin(false) AS invalid";
    assert_projection(
        sql,
        Version::V2,
        br#"{"x":3,"y":4}"#,
        json!({
            "angle": 927, "base10": 2, "natural": 0, "power": 8
        }),
    );
    assert_projection(
        "SELECT VALUE log('100') FROM 'in/+'",
        Version::V1,
        b"{}",
        json!(2.0),
    );
    assert!(Query::parse("SELECT atan2(1) AS a", Version::V2).is_err());
}

#[test]
fn numeric_comparisons_preserve_integers_beyond_binary64_precision() {
    let sql = "SELECT i > d AS greater, d < i AS less, i = d AS same_rounded, d = n AS equal, \
        -1 > -1.25 AS signed, 1 < 1.25 AS fractional, sqrt('1e+2') AS root";
    let body = br#"{"i":18014398509481985,"d":18014398509481984.0,"n":18014398509481984}"#;
    for version in [Version::V1, Version::V2] {
        assert_projection(
            sql,
            version,
            body,
            json!({
                "greater":true, "less":true, "same_rounded":false, "equal":true,
                "signed":true, "fractional":true,
                "root":if matches!(version, Version::V1) { json!(10.0) } else { json!(10) }
            }),
        );
    }
}

#[test]
fn dynamic_object_keys_count_against_the_shared_work_budget() {
    let key = "x".repeat(60_000);
    let raw = serde_json::to_vec(&json!({"obj": {(key.clone()): 1}, "key": key})).unwrap();
    let payload = Payload::new(&raw);
    let input = Input {
        payload: &payload,
        topic: "",
        account: "123456789012",
        client_id: "device",
        now: 0,
        version: Version::V2,
    };
    let query = Query::parse("SELECT * WHERE get(obj, key) = 0", Version::V2).unwrap();
    for _ in 0..150 {
        assert!(matches!(query.project(&input), Ok(None)));
    }
    assert!(payload.limit_exceeded());
}

#[test]
fn regex_uses_search_and_expands_captures_from_the_original_message() {
    let sql = "SELECT regexp_matches(1234, '23') AS found, regexp_matches('zz', 'a') AS absent, \
        regexp_substr(s, pattern) AS first, regexp_replace(s, '(a)(.)', '$2/$1') AS swapped, \
        regexp_replace(true, 'a', 'x') AS converted, regexp_substr(s, '[') AS invalid, \
        regexp_replace(s, '(a)', '$2') AS missing_group FROM 'in/+'";
    assert_projection(
        sql,
        Version::V1,
        br#"{"s":"abcad","pattern":"a."}"#,
        json!({
            "found":true, "absent":false, "first":"ab", "swapped":"b/acd/a", "converted":"true"
        }),
    );
}

#[test]
fn regex_replacement_rejects_oversize_before_using_the_partial_result() {
    let raw = serde_json::to_vec(&json!({"s":"x".repeat(4096)})).unwrap();
    let payload = Payload::new(&raw);
    let input = Input {
        payload: &payload,
        topic: "",
        account: "123456789012",
        client_id: "device",
        now: 0,
        version: Version::V2,
    };
    let sql = format!(
        "SELECT regexp_replace(s, '(.+)', '{}') AS expanded",
        "$1".repeat(33)
    );
    let query = Query::parse(&sql, Version::V2).unwrap();
    let _ = query.project(&input);
    assert!(payload.limit_exceeded());
}

#[test]
fn aws_simple_case_and_searched_case_pick_first_matching_branch() {
    let sql = "SELECT CASE color WHEN 'green' THEN 'go' WHEN 'yellow' THEN 'caution' \
        WHEN 'yellow' THEN 'second' ELSE 'stop' END AS instructions, \
        CASE WHEN n > 10 THEN 'large' WHEN n > 0 THEN 'positive' END AS size, \
        CASE missing WHEN 1 THEN 2 ELSE 3 END AS undefined FROM 'in/+'";
    assert_projection(
        sql,
        Version::V1,
        br#"{"color":"yellow","n":1}"#,
        json!({
            "instructions": "caution", "size": "positive"
        }),
    );
    assert_projection(
        sql,
        Version::V1,
        br#"{"color":"blue","n":0}"#,
        json!({"instructions":"stop"}),
    );
}

#[test]
fn v2_literals_nested_projection_and_array_members() {
    let sql = r#"SELECT nums[1].value AS stats.second, get(nums, '0').value AS stats.first,
        {'with-hyphen': 'O''Brien', "quote": "\"", 'skip': undefined} AS meta,
        [nums[0].value, null, missing] AS values FROM 'in/+' WHERE nums[1].value IN [2, 4]"#;
    let payload = br#"{"nums":[{"value":1},{"value":2}]}"#;
    assert_projection(
        sql,
        Version::V2,
        payload,
        json!({
            "stats": {"first":1,"second":2}, "meta":{"with-hyphen":"O'Brien","quote":"\""},
            "values":[1,null,null],
        }),
    );
    assert_projection(
        "SELECT {'data': 4} FROM 'in/+'",
        Version::V2,
        payload,
        json!({"data":4}),
    );
    assert_projection(
        "SELECT VALUE [1,2] FROM 'in/+'",
        Version::V2,
        payload,
        json!([1, 2]),
    );
    assert!(Query::parse(sql, Version::V1).is_err());
}

#[test]
fn keyword_like_json_keys_are_contextual() {
    assert_projection(
        "SELECT payload.value AS value, payload.undefined AS status.undefined, \
         undefined AS missing FROM 'in/+' WHERE payload.where AND payload.null IS NULL",
        Version::V2,
        br#"{"payload":{"value":42,"undefined":"present","where":true,"null":null}}"#,
        json!({"value":42,"status":{"undefined":"present"}}),
    );
}

#[test]
fn null_is_not_undefined_and_where_uses_original_fields() {
    let sql = "SELECT isNull(a) AS a_null, isUndefined(missing) AS absent, \
        isNull(missing) AS missing_null, isUndefined(a) AS null_missing, \
        get_or_default(a, 'fallback') AS fallback, get_or_default(n, 'no') AS retained, \
        'changed' AS n FROM 'in/+' WHERE a IS NULL AND missing IS UNDEFINED AND NOT n IS NULL \
        AND n NOT IN [0, 1]";
    assert_projection(
        sql,
        Version::V2,
        br#"{"a":null,"n":2}"#,
        json!({
            "a_null":true, "absent":true, "missing_null":false, "null_missing":false,
            "fallback":"fallback", "retained":2, "n":"changed",
        }),
    );
    assert!(project(sql, Version::V2, br#"{"a":null,"n":1}"#).is_none());
    assert!(project(sql, Version::V2, br#"{"n":2}"#).is_none());
    assert!(project(sql, Version::V2, br#"{"a":null,"n":2,"missing":false}"#).is_none());
}

#[test]
fn casts_distinguish_sql_versions_and_skip_failed_conversions() {
    assert_projection(
        "SELECT CAST(true AS Int) AS bit, CAST(-1.25 AS Integer) AS rounded, \
            CAST(0 AS BOOLEAN) AS zero, CAST('TRUE' AS Bool) AS t, CAST(-5 AS Bool) AS n, \
            CAST(10.0 AS Decimal) AS whole, CAST('x' AS INT) AS bad, sql_version() AS ver",
        Version::V2,
        b"{}",
        json!({"bit":1,"rounded":-2,"zero":false,"t":true,"n":true,"whole":10,"ver":"2016-03-23"}),
    );
    assert_projection(
        "SELECT CAST(10 AS DOUBLE) AS d, CAST(true AS NVarChar) AS text, \
            CAST(a AS VARCHAR) AS object, sql_version() AS ver",
        Version::V1,
        br#"{"a":{"key":1}}"#,
        json!({"d":10.0,"text":"true","object":"{\"key\":1}","ver":"2015-10-08"}),
    );
    assert!(Query::parse("SELECT CAST(0 AS BOOL) AS bool", Version::V1).is_err());
}

#[test]
fn deterministic_string_functions_and_index_bounds() {
    assert_projection(
        "SELECT substring(s, 1, 3) AS sub, substring(s, 3, 1) AS empty, substring(s, -5, 100) AS all_text, \
        substring(123, 2) AS numeric, substring('012345', 2.745) AS fractional, get(s, 1) AS character, \
        indexof(s, 'Z') AS index, length(s) AS count, numbytes(s) AS count_bytes, \
        concat(lower('HELLO'), '-', 42) AS assembled, concat([1, 2], 3, [4]) AS array, \
        upper(ltrim('  abc')) AS cap, lpad('x', 2) AS left, rpad('x', 2) AS right, \
        trim(' x ') AS trimmed, replace(s, '€','EUR') AS replaced \
        WHERE startswith(s, 'é') AND endswith(s, 'Z')",
        Version::V2,
        "{\"s\":\"é€Z\"}".as_bytes(),
        json!({
            "sub":"€Z", "empty":"", "all_text":"é€Z", "numeric":"3", "fractional":"2345",
            "character":"€", "index":2, "count":3, "count_bytes":6, "assembled":"hello-42",
            "array":[1,2,3,4], "cap":"ABC", "left":"  x", "right":"x  ", "trimmed":"x", "replaced":"éEURZ"
        }),
    );
}

#[test]
fn numeric_builtin_and_hash_vectors() {
    assert_projection(
        "SELECT abs(-5) AS a, floor('2.7') AS f, ceil(2.1) AS c, round(-1.5) AS r, \
        chr(65) AS letter, sign('0.5') AS s, bitand(13, 5) AS b, mod(3.5, 2) AS m, \
        nanvl(null, 8) AS defaulted, sha256('hello') AS sha",
        Version::V2,
        b"{}",
        json!({"a":5,"f":2,"c":3,"r":-2,"letter":"A","s":1,"b":5,
            "m":1.5,"defaulted":8,"sha":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}),
    );
    assert_projection(
        "SELECT md5('hello') AS legacy, sha224(1234) AS converted, md5(null) AS invalid",
        Version::V1,
        b"{}",
        json!({"legacy":"5d41402abc4b2a76b9719d911017c592","converted":"99fb2f48c6af4761f904fc85f95eb56190e5d40b1f44ec3a9c1fa319"}),
    );
}

#[test]
fn raw_wildcard_preserves_bytes_and_base64_handles_binary() {
    let payload = b"\xff\x00\x05";
    for sql in [
        "SELECT *",
        "SELECT VALUE *",
        "SELECT * WHERE timestamp() = 49000",
    ] {
        assert_eq!(project(sql, Version::V2, payload).unwrap(), payload);
    }
    assert_projection(
        "SELECT encode(*, 'base64') AS data",
        Version::V2,
        payload,
        json!({"data":"/wAF"}),
    );
    assert_projection(
        "SELECT decode(s, 'base64').msg AS obj, decode('aGk=', 'base64') AS scalar, \
        decode('!', 'base64') AS bad",
        Version::V2,
        br#"{"s":"eyJtc2ciOjN9"}"#,
        json!({"obj":3,"scalar":"hi","bad":null}),
    );
    assert_projection(
        "SELECT n AS x, *, * AS original, n AS stats.count",
        Version::V2,
        br#"{"n":5,"stats":{"room":2}}"#,
        json!({"x":5,"n":5,"stats":{"room":2,"count":5},"original":{"n":5,"stats":{"room":2}}}),
    );
}

#[test]
fn encoders_and_templates_share_strict_syntax_and_versions() {
    for sql in [
        "SELECT encode(*, 'hex') AS x",
        "SELECT decode(x, other) AS x",
        "SELECT aws_lambda('anything', *) AS x",
        "SELECT rand() AS x",
        "SELECT get_secret('id') AS x",
        "SELECT substring('a', 1, 2, 3) AS x",
        "SELECT upper() AS x",
        "SELECT a AS x, b AS x.y",
        "SELECT CASE a ELSE 1 END AS x",
        "SELECT CASE a WHEN 1 THEN 2 AS x",
    ] {
        assert!(Query::parse(sql, Version::V2).is_err(), "{sql}");
    }
    assert!(Query::parse("SELECT isNull(a) AS x", Version::V1).is_err());
    assert!(Expr::template("length(a)}", Version::V1).is_err());
    let (expression, suffix) = Expr::template("get({'k': 'a}b'}, 'k')}/tail", Version::V2).unwrap();
    let payload = Payload::new(b"{}");
    let input = Input {
        payload: &payload,
        topic: "in/room",
        account: "123456789012",
        client_id: "sender",
        now: 0,
        version: Version::V2,
    };
    assert_eq!(suffix, "/tail");
    assert_eq!(expression.eval(&input).as_deref(), Some(&json!("a}b")));
}

#[test]
fn syntax_depth_projection_size_and_per_publication_work_are_bounded() {
    let deep = format!(
        "SELECT VALUE {}1{}",
        "(".repeat(MAX_DEPTH + 1),
        ")".repeat(MAX_DEPTH + 1)
    );
    assert!(Query::parse(&deep, Version::V2).is_err());

    let raw = serde_json::to_vec(&json!({"s":"x".repeat(70_000)})).unwrap();
    let payload = Payload::new(&raw);
    let input = Input {
        payload: &payload,
        topic: "in/room",
        account: "123456789012",
        client_id: "sender",
        now: 0,
        version: Version::V2,
    };
    let oversize = Query::parse("SELECT s AS a, s AS b", Version::V2).unwrap();
    assert!(oversize.project(&input).is_err());
    assert!(!payload.limit_exceeded());

    let expensive = Query::parse("SELECT * WHERE lower(s) = upper(s)", Version::V2).unwrap();
    for _ in 0..100 {
        assert!(matches!(expensive.project(&input), Ok(None)));
        if payload.limit_exceeded() {
            break;
        }
    }
    assert!(payload.limit_exceeded());
}

#[test]
fn oversized_intermediate_is_not_an_undefined_property() {
    let raw = vec![b'x'; MAX_PAYLOAD];
    let payload = Payload::new(&raw);
    let input = Input {
        payload: &payload,
        topic: "in",
        account: "123456789012",
        client_id: "sender",
        now: 0,
        version: Version::V2,
    };
    let query = Query::parse("SELECT encode(*, 'base64') AS data", Version::V2).unwrap();
    let _ = query.project(&input);
    assert!(payload.limit_exceeded());
}

#[test]
fn string_builtin_charges_its_output_copy_before_returning() {
    let payload = Payload::new(b"");
    let input = Input {
        payload: &payload,
        topic: "in",
        account: "123456789012",
        client_id: "sender",
        now: 0,
        version: Version::V2,
    };
    let inner = "x".repeat(1024);
    let value = format!(" {inner} ");
    let exact = 32 + value.len() + inner.len();
    let trim = Expr::Call(Builtin::Trim, vec![Expr::Literal(Value::String(value))]);
    payload.budget.set(Some(exact - 1));
    assert!(trim.eval(&input).is_none());
    assert!(payload.limit_exceeded());
    payload.budget.set(Some(exact));
    assert_eq!(trim.eval(&input).as_deref(), Some(&Value::String(inner)));
    assert_eq!(payload.budget.get(), Some(0));

    assert_projection(
        "SELECT lower('ΟΣ') AS lower, upper('ΐ') AS upper",
        Version::V2,
        b"{}",
        json!({"lower": "ΟΣ".to_lowercase(), "upper": "ΐ".to_uppercase()}),
    );
}
