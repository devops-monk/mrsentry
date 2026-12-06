"""The fix MR and the chat message say what is fixed and what stays."""

from __future__ import annotations

from mrsentry.config import NotifyConfig, Severity
from mrsentry.deps import map_vulnerabilities
from mrsentry.deps.adapters import parse_gradle_tree
from mrsentry.ecr import ScanProfile, ScanResult, Vulnerability
from mrsentry.fix import FixResult, PlannedGroup, VerifyOutcome
from mrsentry.fix.editors import Change
from mrsentry.fix.outcome import build_outcome, outcome_markdown
from mrsentry.notify import fix_alert, payload

TREE = """\
compileClasspath
+--- org.apache.logging.log4j:log4j-core:2.14.1
+--- org.yaml:snakeyaml:1.30
\\--- org.example:legacy:1.0
"""


def v(vid, pkg, ver, fixed, sev=Severity.critical):
    return Vulnerability(id=vid, severity=sev, package=pkg, version=ver, fixed_version=fixed, ecosystem="maven")


def setup():
    vulns = [v("CVE-1", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.17.0"),
             v("CVE-2", "org.yaml:snakeyaml", "1.30", "2.0", Severity.high),       # major upgrade, not allowed
             v("CVE-3", "org.example:legacy", "1.0", "", Severity.high)]            # nothing published
    scan = ScanResult(image_uri="", repository="demo", tag="", digest="", profile=ScanProfile(), source="osv",
                      kind="source", vulnerabilities=vulns)
    g = parse_gradle_tree(TREE, "", "build.gradle")
    scan.mapping = map_vulnerabilities(vulns, [g], allow_major=False)
    res = FixResult()
    res.applied = [(PlannedGroup(g, [Change("org.apache.logging.log4j:log4j-core", "2.14.1", "2.17.0", "direct",
                                            ["CVE-1"])]), ["build.gradle"])]
    res.verify = VerifyOutcome(ok=True)
    return scan, res


def test_outcome_separates_fixed_from_not_fixed_with_reasons():
    scan, res = setup()
    o = build_outcome(res, scan, allow_major=False)
    assert [i.package for i in o.fixed] == ["org.apache.logging.log4j:log4j-core"] and o.fixed[0].target == "2.17.0"
    why = {i.package: i.note for i in o.remaining}
    assert "no fixed version has been published" in why["org.example:legacy"]
    assert "major upgrade to 2.0" in why["org.yaml:snakeyaml"]
    md = "\n".join(outcome_markdown(o))
    assert "Fixed by this MR: 1 package(s)" in md and "Not fixed by this MR: 2 package(s)" in md


def test_slack_message_has_sections_and_the_mr_button():
    scan, res = setup()
    a = fix_alert(NotifyConfig(min_severity=Severity.high), project="grp/demo",
                  outcome=build_outcome(res, scan), mr_url="https://gitlab.com/grp/demo/-/merge_requests/3",
                  verified=True)
    assert a is not None
    p = payload("slack", a)
    text = str(p["blocks"])
    assert p["blocks"][0]["type"] == "header" and "Fixed by this MR: 1" in text and "Not fixed: 2" in text
    assert "no fixed version has been published" in text
    assert p["blocks"][-1]["elements"][0]["url"].endswith("/merge_requests/3")


def test_nothing_fixable_still_alerts_without_an_mr_link():
    scan, res = setup()
    res.applied = []
    a = fix_alert(NotifyConfig(min_severity=Severity.high), project="grp/demo",
                  outcome=build_outcome(res, scan), mr_url="", verified=None)
    assert a is not None and "no automatic fix" in a.title and not a.url
    assert "actions" not in str(payload("slack", a))


def test_generic_webhook_gets_plain_lines():
    scan, res = setup()
    a = fix_alert(NotifyConfig(min_severity=Severity.high), project="p", outcome=build_outcome(res, scan),
                  mr_url="https://x/mr/1", verified=True)
    assert a is not None and "Not fixed" in payload("generic", a)["text"]


def test_image_tags_are_found_and_bumped_in_place(tmp_path):
    from mrsentry.deps.images import apply_updates, find_images, newest_tag

    (tmp_path / "Dockerfile").write_text(
        "FROM --platform=linux/amd64 eclipse-temurin:17.0.8-jre-alpine AS run\nCOPY a b\n")
    (tmp_path / "build.gradle").write_text("jib {\n  from {\n    image = 'gradle:8.10-jdk21'\n  }\n}\n")
    (tmp_path / ".gitlab-ci.yml").write_text(
        "build:\n  image: ${CI_REGISTRY}/x:1\ntest:\n  image: node:20.1\n")
    (tmp_path / "x.yml").write_text("image: node:20.1\n")
    found = {(i.file, i.tag) for i in find_images(tmp_path)}
    assert found == {("Dockerfile", "17.0.8-jre-alpine"), ("build.gradle", "8.10-jdk21"), (".gitlab-ci.yml", "20.1")}
    assert newest_tag("8.10-jdk21", ["8.10-jdk17", "8.14.3-jdk21", "9.0-jdk21", "8.12-jdk21-alpine"]) == "8.14.3-jdk21"
    assert newest_tag("20.1", ["21.0", "20.19.5", "20.2-rc1"]) == "20.19.5"
    ims = [i for i in find_images(tmp_path) if i.file == "build.gradle"]
    ims[0].newer = "8.14.3-jdk21"
    assert apply_updates(tmp_path, ims) == ["build.gradle"]
    assert "image = 'gradle:8.14.3-jdk21'" in (tmp_path / "build.gradle").read_text()


def test_slack_message_lists_image_updates():
    from mrsentry.deps.images import ImageUpdate

    scan, res = setup()
    im = ImageUpdate("Dockerfile", 1, "gradle:8.10-jdk21", "gradle", "8.10-jdk21", "8.14.3-jdk21")
    a = fix_alert(NotifyConfig(min_severity=Severity.high), project="p", outcome=build_outcome(res, scan),
                  mr_url="https://x/mr/1", verified=True, images=[im])
    assert a is not None and "Container image tags updated: 1" in str(payload("slack", a)["blocks"])


def test_maven_latest_skips_pre_releases():
    import httpx

    from mrsentry.fix.registry import Registry

    xml = ("<metadata><versioning><latest>3.0.0-beta3</latest><release>3.0.0-beta3</release><versions>"
           "<version>2.25.3</version><version>2.25.4</version><version>3.0.0-beta3</version>"
           "</versions></versioning></metadata>")
    reg = Registry()
    reg.http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=xml)))
    assert reg.latest("maven", "org.apache.logging.log4j:log4j-core") == "2.25.4"


def test_partial_fix_is_reported_as_still_affected():
    vulns = [v("CVE-A", "org.yaml:snakeyaml", "1.26", "1.31", Severity.high),
             v("CVE-B", "org.yaml:snakeyaml", "1.26", "2.0", Severity.high)]
    scan = ScanResult(image_uri="", repository="demo", tag="", digest="", profile=ScanProfile(), source="osv",
                      kind="source", vulnerabilities=vulns)
    g = parse_gradle_tree("compileClasspath\n\\--- org.yaml:snakeyaml:1.26\n", "", "build.gradle")
    scan.mapping = map_vulnerabilities(vulns, [g], allow_major=False)
    res = FixResult()
    res.applied = [(PlannedGroup(g, [Change("org.yaml:snakeyaml", "1.26", "1.31", "direct", ["CVE-A"])]), [])]
    o = build_outcome(res, scan)
    assert [i.ids for i in o.fixed] == [["CVE-A"]]
    assert o.remaining[0].ids == ["CVE-B"] and "fixed in 2.0" in o.remaining[0].note
    assert "Not fixed by this MR: 1 package(s), 1 CVE(s)" in "\n".join(outcome_markdown(o))


def test_requirements_check_renders_and_missing_jira_is_explained():
    from mrsentry.config import IssuesConfig
    from mrsentry.issues import linked_issues
    from mrsentry.report import guide_markdown as render_guide
    from mrsentry.review.schema import RequirementCheck, ReviewerGuide

    g = ReviewerGuide(requirements=[
        RequirementCheck(requirement="Guests cannot pay by invoice", status="met", evidence="OrderManager.createOrder"),
        RequirementCheck(requirement="Cancel before shipping", status="missing", evidence="no cancel method")])
    md = render_guide(g)
    assert "Requirements check" in md and "✅ met" in md and "❌ missing" in md

    class GL:
        def mr_closes_issues(self, *a):
            return []

    issues, notes = linked_issues(IssuesConfig(gitlab=False), GL(), 1,
                                  {"iid": 1, "title": "SCRUM-5 orders", "source_branch": "x"}, jira=None)
    assert issues == [] and any("SCRUM-5" in n and "not configured" in n for n in notes)


def test_requirements_fallback_call(monkeypatch):
    from mrsentry.review.engine import ReviewEngine
    from mrsentry.review.schema import RequirementCheck, RequirementList

    class FakeLLM:
        def structured(self, role, messages, model, **kw):
            assert model is RequirementList
            return RequirementList(requirements=[RequirementCheck(requirement="Cancel", status="missing")])

    eng = ReviewEngine.__new__(ReviewEngine)
    eng.llm = FakeLLM()
    from mrsentry.config import ReviewConfig
    eng.cfg = ReviewConfig()
    eng.cfg.agent.enabled = False
    eng.root = None

    class R:
        findings: list = []

    got = eng.check_requirements([], [], R(), "SCRUM-5", "SCRUM-5 ticket")
    assert got[0].status == "missing"


def test_jira_key_from_commit_message(monkeypatch):
    from mrsentry.config import IssuesConfig
    from mrsentry.issues import linked_issues

    class GL:
        def mr_closes_issues(self, *a):
            return []

        def mr_commits(self, *a):
            return [{"title": "feat(SCRUM-5): add cancel order", "message": "feat(SCRUM-5): add cancel order"}]

    cfg = IssuesConfig(gitlab=False)
    _, notes = linked_issues(cfg, GL(), 1, {"iid": 1, "title": "Add cancel", "source_branch": "x", "description": ""},
                             jira=None)
    assert any("SCRUM-5" in n for n in notes)
