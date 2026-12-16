mod common;
use common::*;

fn setup(handler: impl Fn(&Recorded) -> Reply + Send + 'static, scope: &[&str]) -> (Mock, Machine) {
    let mock = Mock::start(handler);
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "TOKEN-P", "RP", 7200, scope);
    (mock, m)
}

fn run(m: &Machine, mock: &Mock, args: &[&str]) -> Output {
    let mut a = vec!["--profile", "p"];
    a.extend_from_slice(args);
    m.run(&mock.origin, &a)
}

#[test]
fn status_codes_map_to_distinct_exits() {
    for (status, body, code) in [
        (401, r#"{"message":"Authorization Error"}"#, 3),
        (
            403,
            r#"{"message":"Authorization Error","errors":[{"resource":"AccessToken","field":"activity:read_permission","code":"missing"}]}"#,
            4,
        ),
        (404, r#"{"message":"Record Not Found"}"#, 5),
        (429, r#"{"message":"Rate Limit Exceeded"}"#, 6),
        (502, "bad gateway", 7),
        (400, r#"{"message":"Bad Request"}"#, 9),
        (422, "{}", 9),
    ] {
        let (mock, m) = setup(
            move |r| {
                if r.target.starts_with("/oauth") {
                    Reply::status(400, "{}")
                } else {
                    Reply::status(status, body)
                }
            },
            &["read"],
        );
        let o = run(&m, &mock, &["api", "getActivityById", "--id", "1"]);
        assert_eq!(o.code, code, "{status}: {}", o.err());
        assert!(!o.err().contains("TOKEN-P"));
    }
}

#[test]
fn forbidden_names_required_scope_from_registry() {
    let (mock, m) = setup(
        |_| {
            Reply::status(
                403,
                r#"{"message":"Authorization Error","errors":[{"resource":"AccessToken","field":"activity:read_permission","code":"missing"}]}"#,
            )
        },
        &["read"],
    );
    let o = run(&m, &mock, &["api", "getLoggedInAthleteActivities"]);
    assert_eq!(o.code, 4);
    assert!(o.err().contains("requires activity:read"), "{}", o.err());
    assert!(o.err().contains("granted: read"));
    assert!(o.err().contains("warning"), "preflight warning expected");
    let o = run(
        &m,
        &mock,
        &["api", "updateLoggedInAthlete", "--weight", "70"],
    );
    assert!(o.err().contains("profile:write"));
}

#[test]
fn rate_limit_headers_are_surfaced() {
    let (mock, m) = setup(
        |_| Reply {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-RateLimit-Limit".into(), "200,2000".into()),
                ("X-RateLimit-Usage".into(), "13,40".into()),
                ("X-ReadRateLimit-Limit".into(), "100,1000".into()),
                ("X-ReadRateLimit-Usage".into(), "9,30".into()),
            ],
            body: b"{\"id\":1}".to_vec(),
        },
        &["read"],
    );
    let o = run(&m, &mock, &["-v", "api", "getLoggedInAthlete"]);
    assert_eq!(o.code, 0);
    assert!(
        o.err().contains("overall 15min 13/200 day 40/2000"),
        "{}",
        o.err()
    );
    assert!(o.err().contains("read 15min 9/100 day 30/1000"));
    let o = run(
        &m,
        &mock,
        &["--output", "json", "api", "getLoggedInAthlete"],
    );
    let v: serde_json::Value = serde_json::from_str(&o.out()).unwrap();
    assert_eq!(v["status"], 200);
    assert_eq!(v["rate_limit"]["usage"]["15min"], 13);
    assert_eq!(v["rate_limit"]["read_limit"]["day"], 1000);
    assert_eq!(v["body"]["id"], 1);
    // quiet by default
    assert!(!run(&m, &mock, &["api", "getLoggedInAthlete"])
        .err()
        .contains("rate-limit"));
}

#[test]
fn rate_limited_reports_usage_and_exit_6() {
    let (mock, m) = setup(
        |_| Reply {
            status: 429,
            headers: vec![
                ("X-RateLimit-Limit".into(), "100,1000".into()),
                ("X-RateLimit-Usage".into(), "101,500".into()),
            ],
            body: b"{\"message\":\"Rate Limit Exceeded\"}".to_vec(),
        },
        &["read"],
    );
    let o = run(&m, &mock, &["api", "getLoggedInAthlete"]);
    assert_eq!(o.code, 6);
    assert!(o.err().contains("101/100"), "{}", o.err());
}

#[test]
fn transport_failure_is_exit_8() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    drop(l);
    let m = Machine::new();
    seed(&m, &origin, "p", "TOKEN-P", "RP", 7200, &["read"]);
    let o = m.run(&origin, &["--profile", "p", "api", "getLoggedInAthlete"]);
    assert_eq!(o.code, 8, "{}", o.err());
    assert!(!o.err().contains("TOKEN-P"));
}

#[test]
fn path_query_and_pagination_encoding() {
    let (mock, m) = setup(|_| Reply::json("[]"), &["read"]);
    assert_eq!(
        run(&m, &mock, &["api", "getGearById", "--id", "a b/c?d"]).code,
        0
    );
    assert_eq!(
        run(
            &m,
            &mock,
            &[
                "api",
                "getLoggedInAthleteActivities",
                "--page",
                "2",
                "--per-page=5",
                "--after",
                "100"
            ]
        )
        .code,
        0
    );
    assert_eq!(
        run(
            &m,
            &mock,
            &[
                "api",
                "getActivityStreams",
                "--id",
                "9",
                "--keys",
                "time,watts",
                "--key-by-type",
                "true"
            ]
        )
        .code,
        0
    );
    assert_eq!(
        run(
            &m,
            &mock,
            &["api", "exploreSegments", "--bounds", "1.5,2,3,4"]
        )
        .code,
        0
    );
    let t: Vec<String> = mock.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(t[0], "/api/v3/gear/a%20b%2Fc%3Fd");
    assert_eq!(
        t[1],
        "/api/v3/athlete/activities?after=100&page=2&per_page=5"
    );
    assert_eq!(
        t[2],
        "/api/v3/activities/9/streams?keys=time,watts&key_by_type=true"
    );
    assert_eq!(t[3], "/api/v3/segments/explore?bounds=1.5,2,3,4");
    // type validation happens before any request
    let n = mock.requests().len();
    assert_eq!(
        run(
            &m,
            &mock,
            &["api", "getLoggedInAthleteActivities", "--page", "two"]
        )
        .code,
        2
    );
    assert_eq!(mock.requests().len(), n);
}

#[test]
fn json_and_form_bodies() {
    let (mock, m) = setup(|_| Reply::json("{}"), &["activity:write"]);
    let f = m.dir.join("upd.json");
    std::fs::write(&f, r#"{"name":"Morning ride","hide_from_home":true}"#).unwrap();
    let at = format!("@{}", f.display());
    assert_eq!(
        run(
            &m,
            &mock,
            &["api", "updateActivityById", "--id", "5", "--json", &at]
        )
        .code,
        0
    );
    assert_eq!(
        run(
            &m,
            &mock,
            &["api", "updateActivityById", "--id", "5", "--json", "{bad"]
        )
        .code,
        2
    );
    assert_eq!(
        run(
            &m,
            &mock,
            &["api", "starSegment", "--id", "3", "--starred", "true"]
        )
        .code,
        0
    );
    assert_eq!(
        run(
            &m,
            &mock,
            &[
                "api",
                "createActivity",
                "--name",
                "Run & fun",
                "--sport-type",
                "Run",
                "--start-date-local",
                "2026-01-02T03:04:05Z",
                "--elapsed-time",
                "60"
            ]
        )
        .code,
        0
    );
    let r = mock.requests();
    assert_eq!(r[0].method, "PUT");
    assert_eq!(r[0].header("content-type"), Some("application/json"));
    assert_eq!(r[0].body, std::fs::read(&f).unwrap());
    assert_eq!(r.len(), 3);
    assert_eq!(
        r[1].header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(r[1].target, "/api/v3/segments/3/starred");
    assert_eq!(form(&r[1].body), vec![("starred".into(), "true".into())]);
    let f3 = form(&r[2].body);
    assert!(f3.contains(&("name".into(), "Run & fun".into())));
    assert!(f3.contains(&("elapsed_time".into(), "60".into())));
}

#[test]
fn multipart_upload_is_binary_safe() {
    let (mock, m) = setup(|_| Reply::json("{\"id\":1}"), &["activity:write"]);
    let bytes: Vec<u8> = (0..=255u8).chain([13, 10, 45, 45, 0, 255]).collect();
    let file = m.dir.join("my \"ride\".fit");
    std::fs::write(&file, &bytes).unwrap();
    let at = format!("@{}", file.display());
    let o = run(
        &m,
        &mock,
        &[
            "api",
            "createUpload",
            "--file",
            &at,
            "--data-type",
            "fit",
            "--name",
            "Ride",
            "--trainer",
            "0",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let r = &mock.requests()[0];
    assert_eq!(
        (r.method.as_str(), r.target.as_str()),
        ("POST", "/api/v3/uploads")
    );
    let ct = r.header("content-type").unwrap();
    let boundary = ct.strip_prefix("multipart/form-data; boundary=").unwrap();
    let body = &r.body;
    let find = |h: &[u8], n: &[u8]| h.windows(n.len()).position(|w| w == n);
    assert!(find(body, format!("--{boundary}--\r\n").as_bytes()).is_some());
    assert!(find(body, b"name=\"data_type\"\r\n\r\nfit\r\n").is_some());
    assert!(find(body, b"name=\"file\"; filename=\"my %22ride%22.fit\"").is_some());
    let start = find(body, b"application/octet-stream\r\n\r\n").unwrap() + 28;
    assert_eq!(&body[start..start + bytes.len()], &bytes[..]);
    assert_eq!(&body[start + bytes.len()..start + bytes.len() + 2], b"\r\n");
    // raw request multipart
    let o = run(
        &m,
        &mock,
        &[
            "request",
            "POST",
            "/uploads",
            "--form",
            "name=x",
            "--file",
            &format!("file=@{}", file.display()),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert!(mock.requests()[1]
        .header("content-type")
        .unwrap()
        .starts_with("multipart/form-data; boundary="));
}

#[test]
fn binary_responses_pass_through_untouched() {
    let blob: Vec<u8> = vec![0, 159, 146, 150, 255, 10, 13, 0];
    let b2 = blob.clone();
    let (mock, m) = setup(
        move |_| Reply::binary("application/octet-stream", &b2),
        &["read"],
    );
    let o = run(&m, &mock, &["api", "getRouteAsGPX", "--id", "1"]);
    assert_eq!(o.stdout, blob);
    let out = m.dir.join("route.gpx");
    let o = run(
        &m,
        &mock,
        &[
            "--out-file",
            out.to_str().unwrap(),
            "api",
            "getRouteAsGPX",
            "--id",
            "1",
        ],
    );
    assert_eq!(o.code, 0);
    assert!(o.stdout.is_empty());
    assert_eq!(std::fs::read(&out).unwrap(), blob);
    let o = run(
        &m,
        &mock,
        &["--output", "json", "api", "getRouteAsGPX", "--id", "1"],
    );
    let v: serde_json::Value = serde_json::from_str(&o.out()).unwrap();
    assert_eq!(v["body_encoding"], "base64");
}
