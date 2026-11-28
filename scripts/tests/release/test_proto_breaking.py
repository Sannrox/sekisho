"""check-proto-breaking.sh skip, compatible, break, and waiver paths.

Uses a scratch git repository and fake buf/gh on PATH so the suite stays
offline and does not collide with another agent's worktree.
"""

import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

from scripts.tests.release import ROOT

SCRIPT = ROOT / "scripts" / "check-proto-breaking.sh"


def _run(cmd, cwd, env, check=True):
    return subprocess.run(
        cmd, cwd=cwd, env=env, check=check, capture_output=True, text=True
    )


class ProtoBreaking(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(
            tempfile.mkdtemp(prefix=f"pb{os.getpid()}-", dir="/tmp")
        )
        self.work = self.tmp / "w"
        self.bin = self.tmp / "bin"
        self.work.mkdir()
        self.bin.mkdir()
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(self.tmp),
            "GH_CONFIG_DIR": str(self.tmp / "gh"),
            "GITHUB_REPOSITORY": "example/sekisho",
        }
        _run(["git", "init", "-q", "-b", "main"], self.work, self.env)
        for k, v in {
            "user.name": "Proto test",
            "user.email": "proto-test@example.invalid",
            "commit.gpgsign": "false",
        }.items():
            _run(["git", "config", k, v], self.work, self.env)
        (self.work / "README").write_text("start\n")
        _run(["git", "add", "README"], self.work, self.env)
        _run(["git", "commit", "-q", "-m", "start"], self.work, self.env)
        self.base = _run(["git", "rev-parse", "HEAD"], self.work, self.env).stdout.strip()

    def tearDown(self):
        subprocess.run(["rm", "-rf", str(self.tmp)], check=True)

    def git(self, *args: str) -> str:
        return _run(["git", *args], self.work, self.env).stdout.strip()

    def commit_proto(self, body: str, message: str) -> str:
        proto = self.work / "proto"
        proto.mkdir(exist_ok=True)
        (proto / "svc.proto").write_text(body)
        self.git("add", "proto")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def tag(self, name: str, sha: str) -> None:
        self.git("tag", "-a", name, "-m", name, sha)

    def write_bin(self, name: str, script: str) -> None:
        path = self.bin / name
        path.write_text(script)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def fake_buf(self, exit_code: int, stdout: str = "ok\n") -> pathlib.Path:
        args_file = self.tmp / "buf-args"
        self.write_bin(
            "buf",
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" > '{args_file}'\n"
            f"printf '%s' '{stdout}'\n"
            f"exit {exit_code}\n",
        )
        return args_file

    def fake_gh(self, title: str, body: str, labels: list[str]) -> None:
        payload = self.tmp / "pr.json"
        payload.write_text(
            json.dumps({"title": title, "body": body, "labels": [{"name": n} for n in labels]})
        )
        self.write_bin(
            "gh",
            "#!/bin/sh\n"
            f"cat '{payload}'\n",
        )

    def check(self, extra_env=None):
        env = {**self.env, "BASE": self.base, **(extra_env or {})}
        return _run(
            ["bash", str(SCRIPT)],
            self.work,
            env,
            check=False,
        )

    def test_skips_when_there_is_no_final_tag(self):
        args = self.fake_buf(0)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No final v* tag yet", result.stdout)
        self.assertFalse(args.exists())

    def test_skips_when_the_tag_has_no_proto(self):
        self.tag("v0.1.0", self.base)
        args = self.fake_buf(0)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("has no proto/ directory", result.stdout)
        self.assertFalse(args.exists())

    def test_ignores_pre_release_tags(self):
        sha = self.commit_proto('syntax = "proto3";\n', "proto")
        self.tag("v0.1.0", sha)
        (self.work / "README").write_text("rc\n")
        self.git("add", "README")
        self.git("commit", "-q", "-m", "rc")
        later = self.git("rev-parse", "HEAD")
        self.tag("v0.2.0-rc.1", later)
        self.base = later
        args = self.fake_buf(0)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(args.exists())
        self.assertIn("tag=v0.1.0,subdir=proto", args.read_text())
        self.assertNotIn("v0.2.0-rc.1", args.read_text())

    def test_adding_a_field_passes(self):
        sha = self.commit_proto('syntax = "proto3";\nmessage M { int32 a = 1; }\n', "proto")
        self.tag("v0.1.0", sha)
        self.base = sha
        self.commit_proto(
            'syntax = "proto3";\nmessage M { int32 a = 1; int32 b = 2; }\n',
            "add field",
        )
        self.fake_buf(0)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_deleting_a_field_fails_without_a_breaking_marker(self):
        sha = self.commit_proto('syntax = "proto3";\nmessage M { int32 a = 1; }\n', "proto")
        self.tag("v0.1.0", sha)
        self.base = sha
        self.commit_proto('syntax = "proto3";\nmessage M {}\n', "delete field")
        self.fake_buf(100, "field 1 deleted\n")
        self.fake_gh("ci: tweak proto", "no marker", [])
        result = self.check({"PR": "12"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("incompatible proto changes", result.stdout + result.stderr)

    def test_deleting_a_field_passes_when_marked_and_labelled(self):
        sha = self.commit_proto('syntax = "proto3";\nmessage M { int32 a = 1; }\n', "proto")
        self.tag("v0.1.0", sha)
        self.base = sha
        self.commit_proto('syntax = "proto3";\nmessage M {}\n', "delete field")
        self.fake_buf(100, "field 1 deleted\n")
        self.fake_gh("ci!: drop field", "## Breaking\n\ngone.", ["risk:breaking"])
        result = self.check({"PR": "12"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("accepted", result.stdout)

    def test_renumbering_a_field_fails_without_a_breaking_marker(self):
        sha = self.commit_proto('syntax = "proto3";\nmessage M { int32 a = 1; }\n', "proto")
        self.tag("v0.1.0", sha)
        self.base = sha
        self.commit_proto('syntax = "proto3";\nmessage M { int32 a = 2; }\n', "renumber")
        self.fake_buf(100, "field 1 deleted; field 2 added\n")
        self.fake_gh("fix(proto): renumber", "", ["risk:breaking"])
        result = self.check({"PR": "9"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_tool_error_cannot_be_waived(self):
        sha = self.commit_proto('syntax = "proto3";\n', "proto")
        self.tag("v0.1.0", sha)
        self.base = sha
        self.fake_buf(2, "boom\n")
        self.fake_gh("ci!: ignore me", "## Breaking", ["risk:breaking"])
        result = self.check({"PR": "3"})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("without reporting a break", result.stdout + result.stderr)

    def test_removing_proto_fails_without_a_breaking_marker(self):
        sha = self.commit_proto('syntax = "proto3";\n', "proto")
        self.tag("v0.1.0", sha)
        self.base = sha
        self.git("rm", "-q", "-r", "proto")
        self.git("commit", "-q", "-m", "drop proto")
        args = self.fake_buf(0)
        self.fake_gh("chore: cleanup", "", [])
        result = self.check({"PR": "4"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse(args.exists())

    def test_missing_base_fails_closed(self):
        result = _run(["bash", str(SCRIPT)], self.work, self.env, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("BASE is unset", result.stderr)


if __name__ == "__main__":
    unittest.main()
