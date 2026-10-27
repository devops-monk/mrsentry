from mrsentry import context


class LaggingGitLab:
    """MR sha is already the pushed commit; the matching diff version appears one poll later."""

    def __init__(self):
        self.polls = 0

    def project(self, p):
        return {"id": 1}

    def mr(self, pid, iid):
        return {"sha": "new"}

    def mr_versions(self, pid, iid):
        self.polls += 1
        head = "old" if self.polls == 1 else "new"
        return [{"base_commit_sha": "b", "start_commit_sha": "s", "head_commit_sha": head}]

    def mr_diffs(self, pid, iid):
        return []


def test_load_mr_waits_for_diff_version_of_pushed_head(monkeypatch):
    monkeypatch.setattr(context.time, "sleep", lambda s: None)
    gl = LaggingGitLab()
    ctx = context.load_mr(gl, 1, 1)
    assert ctx.refs["head_sha"] == "new" and gl.polls == 2
