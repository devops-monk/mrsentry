import shutil
from pathlib import Path

import pytest

from mrsentry.config import Severity
from mrsentry.deps import adapters, discover, map_vulnerabilities
from mrsentry.deps.versions import Ver, choose_fix
from mrsentry.ecr import Vulnerability

FX = Path(__file__).parent / "fixtures" / "deps"


def vuln(pkg, ver, fixed, eco, cve="CVE-X", sev=Severity.high):
    return Vulnerability(id=cve, severity=sev, package=pkg, version=ver, fixed_version=fixed, ecosystem=eco)


def chain(g, name):
    n = g.find(name)[0]
    return [[x.name for x in p] for p in g.paths_to(n)]


@pytest.mark.parametrize("kind,fn", [("npm", adapters.npm_graph), ("pnpm", adapters.pnpm_graph),
                                     ("yarn", adapters.yarn_graph)])
def test_node_lockfiles_transitive(kind, fn):
    g = fn(FX, FX / kind)
    assert chain(g, "minimist") == [["mkdirp", "minimist"]]
    assert g.find("minimist")[0].version == "0.0.8"
    assert g.find("minimist")[0] not in g.direct


@pytest.mark.parametrize("kind,fn", [("uv", adapters.uv_graph), ("poetry", adapters.poetry_graph)])
def test_python_lockfiles_transitive(kind, fn):
    g = fn(FX, FX / kind)
    assert ["requests", "urllib3"] in chain(g, "urllib3")
    assert g.find("requests")[0] in g.direct


def test_pip_compile_via():
    g = adapters.requirements_graph(FX, FX / "pip")
    assert chain(g, "urllib3") == [["requests", "urllib3"]]
    assert chain(g, "Werkzeug") == [["flask", "werkzeug"]]
    assert g.find("flask")[0] in g.direct


def test_maven_tree():
    g = adapters.parse_maven_tree(adapters._maven_file_to_tree((FX / "maven/deptree.txt").read_text()))
    assert chain(g, "com.fasterxml.jackson.core:jackson-databind") == [[
        "org.springframework.boot:spring-boot-starter-web", "org.springframework.boot:spring-boot-starter-json",
        "com.fasterxml.jackson.core:jackson-databind"]]
    assert g.find("jackson-databind")  # artifactId-only lookup (ECR basic/jar path)
    assert g.find("org.yaml:snakeyaml")[0] in g.direct
    assert g.find("junit:junit")[0].scope == "test"


def test_gradle_tree():
    g = adapters.parse_gradle_tree((FX / "gradle/deps.txt").read_text())
    assert g.find("org.springframework.boot:spring-boot-starter-web")[0].version == "3.1.0"
    assert chain(g, "org.yaml:snakeyaml")[0][-2:] == ["org.springframework.boot:spring-boot-starter",
                                                      "org.yaml:snakeyaml"]
    assert g.find("io.netty:netty-codec-http")[0] in g.direct
    assert g.find("com.google.guava:guava")


def test_discover_and_map(tmp_path):
    for k in ("npm", "uv"):
        shutil.copytree(FX / k, tmp_path / k)
    graphs, notes = discover(tmp_path, run_build_tools=False)
    assert {g.manager for g in graphs} == {"npm", "uv"}
    vs = [vuln("minimist", "0.0.8", "0.2.1, 1.2.6", "npm", "CVE-2021-44906", Severity.critical),
          vuln("urllib3", "1.26.20", "2.5.0", "pypi", "CVE-2025-50181"),
          vuln("left-pad", "1.0.0", "1.1.0", "npm"),
          vuln("openssl", "3.0.2", "3.0.7", "os")]
    m = map_vulnerabilities(vs, graphs, allow_major=False)
    by = {x.package: x for x in m.mappings}
    assert by["minimist"].target_version == "0.2.1"
    assert by["minimist"].path_strings() == ["mkdirp 0.5.1 → minimist 0.0.8"]
    assert by["urllib3"].target_version is None and "major" in by["urllib3"].note
    assert [u.package for u in m.unmapped] == ["left-pad"]
    assert len(m.os_packages) == 1
    assert [x.package for x in m.fixable()] == ["minimist"]
    m2 = map_vulnerabilities(vs, graphs, allow_major=True)
    assert {x.package: x for x in m2.mappings}["urllib3"].target_version == "2.5.0"


def test_versions():
    assert Ver("2.13.4.2") > Ver("2.13.4") > Ver("2.13.4-rc1")
    assert Ver("4.1.94.Final") > Ver("4.1.90.Final")
    assert Ver("31.1-jre") < Ver("32.0.0-jre")
    assert choose_fix("2.13.0", "2.13.4.2, 2.14.0", False) == ("2.13.4.2", "")
    assert choose_fix("1.2.3", "", False)[0] is None
    assert choose_fix("5.0.0", "4.9.0", False)[0] is None
