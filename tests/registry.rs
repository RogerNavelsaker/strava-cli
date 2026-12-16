//! Coverage gate: every operation in the pinned spec has exactly one executable CLI route.
mod common;
use common::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use strava_cli::registry::{self, SPEC_JSON};

const PINNED: &str = "2c7382c26afa165a1b575a86bec02ca89669e5b3b76fc287cf59159122ab37b6";

#[test]
fn spec_is_pinned() {
    let h: String = Sha256::digest(SPEC_JSON.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(h, PINNED);
    let reg = registry::load();
    assert_eq!(reg.spec_sha256, PINNED);
    assert_eq!(
        reg.spec_source,
        "https://developers.strava.com/swagger/swagger.json"
    );
}

#[test]
fn registry_matches_spec_exactly() {
    let spec: serde_json::Value = serde_json::from_str(SPEC_JSON).unwrap();
    let mut want = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            assert!(want.insert((
                method.to_uppercase(),
                path.clone(),
                op["operationId"].as_str().unwrap().to_string()
            )));
        }
    }
    let reg = registry::load();
    let mut got = BTreeSet::new();
    for o in &reg.operations {
        assert!(
            got.insert((o.method.clone(), o.path.clone(), o.id.clone())),
            "duplicate {}",
            o.id
        );
    }
    assert_eq!(want.len(), 31);
    assert_eq!(
        got, want,
        "registry differs from spec (missing/extra/duplicate operation)"
    );
    let ids: BTreeSet<_> = reg.operations.iter().map(|o| &o.id).collect();
    assert_eq!(ids.len(), reg.operations.len());
    for o in &reg.operations {
        assert!(!o.scopes.is_empty(), "{} has no scope", o.id);
    }
}

fn sample(ty: &str, name: &str) -> String {
    match ty {
        "integer" => "7".into(),
        "number" => "1.5".into(),
        "boolean" => "true".into(),
        "array" => "a,b".into(),
        _ if name == "id" => "gear1".into(),
        _ => "x".into(),
    }
}

/// Every operation is runnable end to end: right method, path template and bearer token.
#[test]
fn every_operation_executes() {
    let reg = registry::load();
    let mock = Mock::start(|_| Reply::json("{}"));
    let m = Machine::new();
    seed(
        &m,
        &mock.origin,
        "p",
        "ACCESS1",
        "REFRESH1",
        7200,
        &["read"],
    );
    let upload = m.dir.join("ride.fit");
    std::fs::write(&upload, b"FIT").unwrap();
    for (i, op) in reg.operations.iter().enumerate() {
        let mut args: Vec<String> =
            vec!["--profile".into(), "p".into(), "api".into(), op.id.clone()];
        let mut expect_path = format!("/api/v3{}", op.path);
        for (loc, p) in op.params() {
            if !p.required && !p.file {
                continue;
            }
            let v = if p.file {
                upload.display().to_string()
            } else {
                sample(&p.ty, &p.name)
            };
            if loc == "path" {
                expect_path = expect_path.replace(&format!("{{{}}}", p.name), &v);
            }
            args.push(format!("--{}", p.name));
            args.push(v);
        }
        if op.body.is_some() {
            args.push("--json".into());
            args.push(r#"{"name":"n"}"#.into());
        }
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let before = mock.requests().len();
        let o = m.run(&mock.origin, &argv);
        assert_eq!(o.code, 0, "{}: {}", op.id, o.err());
        let reqs = mock.requests();
        assert_eq!(
            reqs.len(),
            before + 1,
            "{} sent {} requests",
            op.id,
            reqs.len() - before
        );
        let r = &reqs[before];
        assert_eq!(r.method, op.method, "{}", op.id);
        assert_eq!(
            r.target.split('?').next().unwrap(),
            expect_path,
            "{}",
            op.id
        );
        assert_eq!(r.header("authorization"), Some("Bearer ACCESS1"));
        assert!(i < 31);
    }
    // describe works for every operation too
    for op in &reg.operations {
        let o = m.run(&mock.origin, &["api", "describe", &op.id]);
        assert_eq!(o.code, 0);
        assert!(o.out().contains(&op.id));
    }
    let o = m.run(&mock.origin, &["api", "list"]);
    assert_eq!(
        serde_json::from_str::<Vec<serde_json::Value>>(&o.out())
            .unwrap()
            .len(),
        31
    );
}

#[test]
fn unknown_operation_and_param_are_usage_errors() {
    let m = Machine::new();
    seed(&m, "http://127.0.0.1:9", "p", "A", "R", 7200, &["read"]);
    assert_eq!(
        m.run("http://127.0.0.1:9", &["--profile", "p", "api", "nope"])
            .code,
        2
    );
    let o = m.run("http://127.0.0.1:9", &["--profile", "p", "api", "getStats"]);
    assert_eq!(o.code, 2);
    assert!(o.err().contains("requires `--id`"));
    let o = m.run(
        "http://127.0.0.1:9",
        &["--profile", "p", "api", "getStats", "--id", "x"],
    );
    assert_eq!(o.code, 2);
    let o = m.run(
        "http://127.0.0.1:9",
        &[
            "--profile",
            "p",
            "api",
            "getStats",
            "--id",
            "1",
            "--bogus",
            "1",
        ],
    );
    assert_eq!(o.code, 2);
}
