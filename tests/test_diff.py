from mrsentry.diff import (
    evidence_matches,
    from_gitlab_change,
    gitlab_position,
    parse_hunks,
    parse_unified,
)

DIFF = """@@ -1,6 +1,7 @@
 import os
-import sys
+import json
+import re

 def f(x):
     return x
@@ -20,3 +21,4 @@ def g():
     a = 1
+    b = 2
     return a
"""

REFS = {"base_sha": "b" * 40, "start_sha": "s" * 40, "head_sha": "h" * 40}


def test_line_numbers():
    hunks = parse_hunks(DIFF)
    assert len(hunks) == 2
    kinds = [(ln.kind, ln.old, ln.new) for ln in hunks[0].lines[:4]]
    assert kinds == [("ctx", 1, 1), ("del", 2, None), ("add", None, 2), ("add", None, 3)]
    assert [(ln.kind, ln.old, ln.new) for ln in hunks[1].lines] == [("ctx", 20, 21), ("add", None, 22),
                                                                     ("ctx", 21, 23)]


def test_positions_by_kind():
    fd = from_gitlab_change({"old_path": "a.py", "new_path": "a.py", "diff": DIFF})
    add = fd.find(2, "new")
    assert gitlab_position(fd, add, REFS)["new_line"] == 2 and "old_line" not in gitlab_position(fd, add, REFS)
    ctx = fd.find(1, "new")
    p = gitlab_position(fd, ctx, REFS)
    assert p["old_line"] == 1 and p["new_line"] == 1  # context needs both
    rem = fd.find(2, "old")
    p = gitlab_position(fd, rem, REFS)
    assert p["old_line"] == 2 and "new_line" not in p


def test_resolve_snaps_and_rejects_far_lines():
    fd = from_gitlab_change({"old_path": "a.py", "new_path": "a.py", "diff": DIFF})
    assert fd.resolve(22).new == 22
    assert fd.resolve(24).new in (23, 22)  # snapped within 3
    assert fd.resolve(100) is None


def test_annotated_contains_numbers():
    fd = from_gitlab_change({"old_path": "a.py", "new_path": "a.py", "diff": DIFF})
    text = fd.annotated()
    assert "(    ,   2) +import json" in text
    assert "(   2,    ) -import sys" in text


def test_parse_unified_rename_and_new():
    text = ("diff --git a/old.py b/new.py\nsimilarity index 90%\nrename from old.py\nrename to new.py\n"
            "--- a/old.py\n+++ b/new.py\n@@ -1 +1 @@\n-a\n+b\n"
            "diff --git a/n.txt b/n.txt\nnew file mode 100644\n--- /dev/null\n+++ b/n.txt\n@@ -0,0 +1 @@\n+hi\n")
    files = parse_unified(text)
    assert files[0].renamed_file and files[0].old_path == "old.py" and files[0].new_path == "new.py"
    assert files[1].new_file and files[1].hunks[0].lines[0].new == 1


def test_evidence_matching_corrects_offset():
    fd = from_gitlab_change({"old_path": "a.py", "new_path": "a.py", "diff": DIFF})
    src = ["import os", "import json", "import re", "", "def f(x):", "    return x"]
    assert evidence_matches(fd, src, 2, "new", "import re") == 3
    assert evidence_matches(fd, src, 2, "new", "totally made up code") is None
