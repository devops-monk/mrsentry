"""The vulnerability report is a separate whole-repository section; comments are short bullet points."""

from __future__ import annotations

from mrsentry.config import Severity
from mrsentry.deps import map_vulnerabilities
from mrsentry.deps.adapters import parse_gradle_tree
from mrsentry.ecr import ScanProfile, ScanResult, Vulnerability
from mrsentry.report.security import fixing_version, scan_markdown
from mrsentry.review.style import bulletize

TREE = """\
compileClasspath - Compile classpath for source set 'main'.
+--- org.springframework.boot:spring-boot-starter-web:3.2.0
|    \\--- com.fasterxml.jackson.core:jackson-databind:2.15.0
|         \\--- com.fasterxml.jackson.core:jackson-core:2.15.0
\\--- org.yaml:snakeyaml:1.30
"""


def vuln(vid, pkg, ver, fixed, sev=Severity.critical, title="Remote code execution", cvss=9.8):
    return Vulnerability(id=vid, severity=sev, package=pkg, version=ver, fixed_version=fixed, ecosystem="maven",
                         title=title, cvss=cvss, url=f"https://osv.dev/{vid}")


def scan(vulns, *, mapped=True):
    r = ScanResult(image_uri="", repository="demo", tag="", digest="", profile=ScanProfile.__new__(ScanProfile),
                   source="osv", kind="source", vulnerabilities=vulns, min_severity=Severity.high)
    if mapped:
        g = parse_gradle_tree(TREE, "", "build.gradle")
        r.mapping = map_vulnerabilities(vulns, [g], allow_major=False)
    return r


def test_constraint_lines_are_not_dependencies():
    g = parse_gradle_tree("compileClasspath\n+--- a:b:1.0 (c)\n\\--- c:d:2.0\n", "", "build.gradle")
    assert [n.name for n in g.direct] == ["c:d"]


def test_one_fix_version_covers_every_cve_of_a_package():
    vs = [vuln("CVE-1", "x:y", "2.15.0", "2.15.1, 2.14.3"), vuln("CVE-2", "x:y", "2.15.0", "2.16.0, 2.15.4")]
    assert fixing_version("2.15.0", vs)[0] == "2.15.4"
    assert fixing_version("1.0", [vuln("CVE-3", "x:y", "1.0", "")]) == ("", "no fixed version published")


def test_table_names_the_parent_dependency_and_the_fixed_version():
    md = scan_markdown(scan([vuln("CVE-9", "com.fasterxml.jackson.core:jackson-core", "2.15.0", "2.15.4"),
                             vuln("CVE-8", "org.yaml:snakeyaml", "1.30", "")]))
    assert "| Severity | Package | Installed | Comes from | Fixed in | Vulnerabilities |" in md
    assert "**transitive**, pulled in by `org.springframework.boot:spring-boot-starter-web 3.2.0`" in md
    assert "**direct** dependency" in md
    assert "**2.15.4**" in md and "No fix available yet" in md
    assert "CVE-9" in md and "Remote code execution" in md and "whole repository" in md


def test_untraced_findings_still_show_fixed_versions():
    md = scan_markdown(scan([vuln("CVE-9", "x:y", "1.0.0", "1.0.5, 2.0.1")], mapped=False))
    assert "not traced" in md and "**1.0.5**" in md


def test_bulletize_splits_prose_and_leaves_lists_and_code_alone():
    assert bulletize("Null is not checked. It crashes the request. Add a guard.") == \
        "- Null is not checked.\n- It crashes the request.\n- Add a guard."
    assert bulletize("- already\n- a list") == "- already\n- a list"
    assert bulletize("One sentence only.") == "One sentence only."
    assert bulletize("Use this. Then run:\n```\nx\n```") .startswith("Use this.")
