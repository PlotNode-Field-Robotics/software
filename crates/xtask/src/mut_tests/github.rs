use crate::github::{Bot, check_merge_request, derezz_plan};
use crate::util::{Sha, parse_utc};
use serde_json::{Value, json};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PUSHED: &str = "2026-12-01T10:00:00Z";

fn comment(id: u64, created: &str, updated: &str) -> Value {
    json!({
        "id": id,
        "user": {"id": 5, "type": "User", "login": "bot"},
        "body": format!("merge-request: {SHA}"),
        "created_at": created,
        "updated_at": updated,
    })
}

fn check(comments: &[Value]) -> Result<u64, String> {
    let sha = Sha::parse(SHA).unwrap();
    let bot = Bot {
        login: "bot",
        id: 5,
    };
    check_merge_request(comments, &bot, &sha, parse_utc(PUSHED).unwrap())
}

#[test]
fn comment_at_or_before_the_push_predates_it() {
    // created == pushed_at is NOT after the push.
    let at = check(&[comment(1, PUSHED, PUSHED)]).unwrap_err();
    assert_eq!(at, "merge-request predates the latest push");
    let before = check(&[comment(2, "2026-12-01T09:59:59Z", "2026-12-01T09:59:59Z")]).unwrap_err();
    assert_eq!(before, "merge-request predates the latest push");
    // An edited comment from before the push still reads as predating it.
    let before_edited =
        check(&[comment(3, "2026-12-01T09:00:00Z", "2026-12-01T11:00:00Z")]).unwrap_err();
    assert_eq!(before_edited, "merge-request predates the latest push");
}

#[test]
fn edited_comment_after_the_push_is_refused_as_edited() {
    let e = check(&[comment(4, "2026-12-01T10:00:01Z", "2026-12-01T10:05:00Z")]).unwrap_err();
    assert_eq!(e, "merge-request comment was edited");
    // Never-edited, one second after the push: accepted, returns the id.
    assert_eq!(
        check(&[comment(5, "2026-12-01T10:00:01Z", "2026-12-01T10:00:01Z")]),
        Ok(5)
    );
}

#[test]
fn unconfigured_bot_is_refused_for_either_missing_half() {
    let sha = Sha::parse(SHA).unwrap();
    let t = parse_utc(PUSHED).unwrap();
    let empty_login = Bot { login: "", id: 5 };
    let zero_id = Bot {
        login: "bot",
        id: 0,
    };
    for bot in [&empty_login, &zero_id] {
        let e = check_merge_request(&[], bot, &sha, t).unwrap_err();
        assert!(e.contains("not configured"), "{e}");
    }
}

fn graphql(nodes: Vec<Value>) -> Value {
    json!({"data": {"repository": {"refs": {
        "pageInfo": {"hasNextPage": false},
        "nodes": nodes,
    }}}})
}

fn node(name: &str, committed: &str, prs: Vec<Value>) -> Value {
    json!({
        "name": name,
        "target": {"committedDate": committed},
        "associatedPullRequests": {"pageInfo": {"hasNextPage": false}, "nodes": prs},
    })
}

#[test]
fn derezz_age_limits_are_strict() {
    let day = 86_400;
    let now = parse_utc("2026-12-10T00:00:00Z").unwrap();
    let exactly = "2026-12-09T00:00:00Z"; // exactly one day before `now`
    let older = "2026-12-08T23:59:59Z"; // one day and one second before
    let ancient = "2026-01-01T00:00:00Z";
    let g = graphql(vec![
        // closed exactly max_age ago: not deleted; its head is old, so it is stale
        node(
            "closed-exact",
            ancient,
            vec![json!({"state": "MERGED", "closedAt": exactly})],
        ),
        // closed just over max_age ago: deleted
        node(
            "closed-older",
            ancient,
            vec![json!({"state": "CLOSED", "closedAt": older})],
        ),
        // no PR, head committed exactly max_age ago: not stale
        node("fresh-exact", exactly, vec![]),
        // no PR, head committed over max_age ago: stale
        node("stale-older", older, vec![]),
        // open PR: neither
        node(
            "open",
            ancient,
            vec![json!({"state": "OPEN", "closedAt": null})],
        ),
    ]);
    let (del, stale) = derezz_plan(&g, now, day).unwrap();
    assert_eq!(del, vec!["wip/closed-older".to_string()]);
    assert_eq!(
        stale,
        vec![
            "wip/closed-exact".to_string(),
            "wip/stale-older".to_string()
        ]
    );
}
