"""Real-toolchain checks: the fix engine regenerates real lockfiles and the vulnerable version disappears.

Runs only with MRSENTRY_E2E_REAL_TOOLS=1 (needs network access to public or mirrored registries). Each case is
skipped when its tool is not installed, so it can run on a laptop or in the `mrsentry:full` image.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from mrsentry.deps import adapters
from mrsentry.fix import editors
from mrsentry.fix.editors import Change

FX = Path(__file__).parent / "fixtures" / "deps"
pytestmark = pytest.mark.skipif(os.environ.get("MRSENTRY_E2E_REAL_TOOLS") != "1",
                                reason="set MRSENTRY_E2E_REAL_TOOLS=1 to run real toolchain checks")
KEEP = {"npm_config_registry", "npm_config_userconfig", "UV_INDEX_URL", "PIP_INDEX_URL", "MAVEN_OPTS"}


def need(tool):
    if not shutil.which(tool):
        pytest.skip(f"{tool} not installed")


def copy(kind, tmp_path):
    d = tmp_path / kind
    shutil.copytree(FX / kind, d)
    return d


@pytest.mark.parametrize("manager,graph_fn", [("npm", adapters.npm_graph), ("pnpm", adapters.pnpm_graph),
                                              ("yarn", adapters.yarn_graph)])
def test_node_pin_regenerates_lock(tmp_path, manager, graph_fn):
    need(manager)
    d = copy(manager, tmp_path)
    assert graph_fn(tmp_path, d).find("minimist")[0].version == "0.0.8"
    editors.edit_node(d, manager, [Change("minimist", "0.0.8", "0.2.4", "pin", ["CVE-2021-44906"])], KEEP)
    g = graph_fn(tmp_path, d)
    assert {n.version for n in g.find("minimist")} == {"0.2.4"}


def test_uv_constraint(tmp_path):
    need("uv")
    d = copy("uv", tmp_path)
    editors.edit_uv(d, [Change("urllib3", "1.26.20", "1.26.19", "pin", ["X"]),
                        Change("idna", "2.10", "2.10", "pin", ["X"])], KEEP)
    g = adapters.uv_graph(tmp_path, d)
    assert g.find("urllib3") and g.find("requests")


def test_poetry_direct_bump(tmp_path):
    need("poetry")
    d = copy("poetry", tmp_path)
    editors.edit_poetry(d, [Change("requests", "2.25.0", "2.32.4", "direct", ["CVE-2024-35195"])], KEEP)
    g = adapters.poetry_graph(tmp_path, d)
    assert g.find("requests")[0].version == "2.32.4"


POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example</groupId>
    <artifactId>e2e</artifactId>
    <version>1.0.0</version>
    <properties><maven.compiler.release>17</maven.compiler.release></properties>
    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-json</artifactId>
            <version>3.1.0</version>
        </dependency>
    </dependencies>
</project>
"""


def test_maven_transitive_pin(tmp_path):
    need("mvn")
    (tmp_path / "pom.xml").write_text(POM)
    g = adapters.maven_graphs(tmp_path, tmp_path, KEEP)[0]
    jd = g.find("com.fasterxml.jackson.core:jackson-databind")[0]
    assert jd not in g.direct and jd.version.startswith("2.15")
    editors.edit_maven_pom(tmp_path / "pom.xml", [Change(jd.name, jd.version, "2.15.4", "pin", ["X"])])
    g2 = adapters.maven_graphs(tmp_path, tmp_path, KEEP)[0]
    assert g2.find("com.fasterxml.jackson.core:jackson-databind")[0].version == "2.15.4"


GRADLE = """plugins { id 'java' }
repositories { mavenCentral() }
dependencies { implementation 'org.springframework.boot:spring-boot-starter-json:3.1.0' }
"""


def test_gradle_constraint(tmp_path):
    need("gradle")
    (tmp_path / "settings.gradle").write_text("rootProject.name = 'e2e'\n")
    (tmp_path / "build.gradle").write_text(GRADLE)
    g = adapters.gradle_graphs(tmp_path, tmp_path, KEEP)[0]
    jd = g.find("com.fasterxml.jackson.core:jackson-databind")[0]
    editors.edit_gradle(tmp_path / "build.gradle", [Change(jd.name, jd.version, "2.15.4", "pin", ["X"])], tmp_path)
    g2 = adapters.gradle_graphs(tmp_path, tmp_path, KEEP)[0]
    assert g2.find("com.fasterxml.jackson.core:jackson-databind")[0].version == "2.15.4"
