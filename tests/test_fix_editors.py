import json
import subprocess
from pathlib import Path

import pytest

from mrsentry.fix import editors
from mrsentry.fix.editors import Change

POM = """<?xml version="1.0" encoding="UTF-8"?>
<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>3.1.0</version>
    </parent>
    <properties>
        <snakeyaml.version>1.33</snakeyaml.version>
    </properties>
    <dependencies>
        <dependency>
            <groupId>org.yaml</groupId>
            <artifactId>snakeyaml</artifactId>
            <version>${snakeyaml.version}</version>
        </dependency>
        <dependency>
            <groupId>com.google.guava</groupId>
            <artifactId>guava</artifactId>
            <version>31.1-jre</version>
        </dependency>
    </dependencies>
    <build>
        <plugins>
            <plugin>
                <dependencies>
                    <dependency><groupId>x</groupId><artifactId>y</artifactId></dependency>
                </dependencies>
            </plugin>
        </plugins>
    </build>
</project>
"""


@pytest.fixture
def ok_run(monkeypatch):
    calls = []

    def fake(cmd, cwd, env_keep, timeout=1200):
        calls.append((cmd, cwd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(editors, "run", fake)
    return calls


def test_maven_property_literal_and_pin(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text(POM)
    editors.edit_maven_pom(pom, [Change("org.yaml:snakeyaml", "1.33", "2.0", "direct", ["CVE-2022-1471"]),
                                 Change("com.google.guava:guava", "31.1-jre", "32.0.0-jre", "direct",
                                        ["CVE-2023-2976"]),
                                 Change("com.fasterxml.jackson.core:jackson-databind", "2.15.0", "2.15.4", "pin",
                                        ["CVE-2023-35116"])])
    x = pom.read_text()
    assert "<snakeyaml.version>2.0</snakeyaml.version>" in x
    assert "<version>32.0.0-jre</version>" in x
    dm = x.index("<dependencyManagement>")
    assert dm < x.index("<dependencies>\n        <dependency>\n            <groupId>org.yaml")  # before project deps
    assert "<artifactId>jackson-databind</artifactId>" in x and "<version>2.15.4</version><!-- mrsentry" in x
    assert x.count("<project>") == 1 and "<plugin>" in x
    # second pin goes into the existing dependencyManagement
    editors.edit_maven_pom(pom, [Change("io.netty:netty-codec-http", "4.1.90.Final", "4.1.108.Final", "pin", ["C"])])
    assert pom.read_text().count("<dependencyManagement>") == 1


def test_gradle_kts_literal_and_constraints(tmp_path):
    b = tmp_path / "build.gradle.kts"
    b.write_text('dependencies {\n    implementation("com.google.guava:guava:31.1-jre")\n}\n')
    editors.edit_gradle(b, [Change("com.google.guava:guava", "31.1-jre", "32.0.0-jre", "direct", ["C1"]),
                            Change("io.netty:netty-codec-http", "4.1.90.Final", "4.1.108.Final", "pin", ["C2"])],
                        tmp_path)
    t = b.read_text()
    assert '"com.google.guava:guava:32.0.0-jre"' in t
    assert 'implementation("io.netty:netty-codec-http:4.1.108.Final") { because("C2") }' in t
    editors.edit_gradle(b, [Change("org.yaml:snakeyaml", "1.33", "2.0", "pin", ["C3"])], tmp_path)
    t = b.read_text()
    assert t.count("// mrsentry: security constraints") == 1 and "org.yaml:snakeyaml:2.0" in t


def test_gradle_version_catalog(tmp_path):
    (tmp_path / "gradle").mkdir()
    cat = tmp_path / "gradle" / "libs.versions.toml"
    cat.write_text('[versions]\nguava = "31.1-jre"\n\n[libraries]\nguava = { module = "com.google.guava:guava", '
                   'version.ref = "guava" }\n')
    b = tmp_path / "build.gradle"
    b.write_text("dependencies {\n    implementation libs.guava\n}\n")
    files = editors.edit_gradle(b, [Change("com.google.guava:guava", "31.1-jre", "32.0.0-jre", "direct", ["C"])],
                                tmp_path)
    assert 'guava = "32.0.0-jre"' in cat.read_text() and str(cat) in files


@pytest.mark.parametrize("manager,key", [("npm", "overrides"), ("yarn", "resolutions"), ("pnpm", "pnpm")])
def test_node_override_and_direct(tmp_path, ok_run, manager, key):
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "dependencies": {"mkdirp": "^0.5.1"}},
                                                      indent=2) + "\n")
    (tmp_path / "yarn.lock").write_text("# yarn lockfile v1\n")
    editors.edit_node(tmp_path, manager, [Change("mkdirp", "0.5.1", "0.5.6", "direct", ["C"]),
                                          Change("minimist", "0.0.8", "0.2.4", "pin", ["C2"])], set())
    data = json.loads((tmp_path / "package.json").read_text())
    assert data["dependencies"]["mkdirp"] == "^0.5.6"
    pinned = data["pnpm"]["overrides"] if manager == "pnpm" else data[key]
    assert pinned == {"minimist": "0.2.4"}
    assert ok_run and ok_run[0][0][0] == manager


def test_poetry_and_uv(tmp_path, ok_run):
    p = tmp_path / "poetry"
    p.mkdir()
    (p / "pyproject.toml").write_text('[tool.poetry]\nname = "a"\n\n[tool.poetry.dependencies]\npython = "^3.9"\n'
                                      'requests = "2.25.0"\n')
    editors.edit_poetry(p, [Change("requests", "2.25.0", "2.32.4", "direct", ["C"]),
                            Change("urllib3", "1.26.4", "1.26.19", "pin", ["C2"])], set())
    t = (p / "pyproject.toml").read_text()
    assert 'requests = "2.32.4"' in t and 'urllib3 = ">=1.26.19"' in t
    u = tmp_path / "uv"
    u.mkdir()
    (u / "pyproject.toml").write_text('[project]\nname = "a"\nversion = "0"\ndependencies = ["requests==2.25.0"]\n')
    editors.edit_uv(u, [Change("requests", "2.25.0", "2.32.4", "direct", ["C"]),
                        Change("urllib3", "1.26.20", "1.26.21", "pin", ["C2"])], set())
    t = (u / "pyproject.toml").read_text()
    assert "requests==2.32.4" in t and 'constraint-dependencies = ["urllib3>=1.26.21"]' in t
    assert ["uv", "lock", "--upgrade-package", "requests", "--upgrade-package", "urllib3"] in [c[0] for c in ok_run]


def test_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text("Requests==2.25.0  # via -r in\nurllib3==1.26.4\n")
    editors.edit_requirements(tmp_path, "requirements.txt", [Change("requests", "2.25.0", "2.32.4", "direct", ["C"]),
                                                             Change("idna", "2.10", "3.7", "pin", ["C2"])])
    t = (tmp_path / "requirements.txt").read_text()
    assert "Requests==2.32.4  # via -r in" in t and "idna==3.7  # mrsentry: C2" in t


def test_lock_failure_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(editors, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 1, "", "E401 boom"))
    (tmp_path / "package.json").write_text('{"dependencies": {}}')
    with pytest.raises(Exception, match="E401"):
        editors.edit_node(Path(tmp_path), "npm", [Change("a", "1", "2", "pin", ["C"])], set())


# ---- Gradle dependency locking -------------------------------------------------------------------------------
def test_gradle_lockfile_is_regenerated_for_a_locked_project(tmp_path, ok_run):
    (tmp_path / "settings.gradle").write_text("rootProject.name = 'x'\n")
    (tmp_path / "gradle.lockfile").write_text("org.slf4j:slf4j-api:1.7.30=compileClasspath\nempty=\n")
    files = editors.regenerate_gradle_locks(tmp_path, tmp_path, set())
    assert files == [tmp_path / "gradle.lockfile"]
    assert ok_run == [(["gradle", "-q", "--console=plain", "--write-locks", "dependencies"], tmp_path)]


def test_gradle_wrapper_and_subproject_task(tmp_path, ok_run):
    (tmp_path / "settings.gradle").write_text("include 'app'\n")
    (tmp_path / "gradlew").write_text("#!/bin/sh\n")
    sub = tmp_path / "app"
    sub.mkdir()
    (sub / "gradle.lockfile").write_text("empty=\n")
    editors.regenerate_gradle_locks(tmp_path, sub, set())
    assert ok_run == [(["./gradlew", "-q", "--console=plain", "--write-locks", ":app:dependencies"], tmp_path)]


def test_no_lockfile_means_no_gradle_run(tmp_path, ok_run):
    (tmp_path / "build.gradle").write_text("dependencies {}\n")
    assert editors.regenerate_gradle_locks(tmp_path, tmp_path, set()) == []
    assert ok_run == []


def test_failed_lock_regeneration_is_an_error_not_a_silent_skip(tmp_path, monkeypatch):
    (tmp_path / "gradle.lockfile").write_text("empty=\n")
    monkeypatch.setattr(editors, "run", lambda cmd, cwd, env_keep, timeout=1200:
                        subprocess.CompletedProcess(cmd, 1, "", "Could not resolve"))
    with pytest.raises(editors.FixError, match="write-locks"):
        editors.regenerate_gradle_locks(tmp_path, tmp_path, set())
