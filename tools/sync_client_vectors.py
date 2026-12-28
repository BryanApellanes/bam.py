"""Copies the service-client vectors from a bam.protocol checkout into tests/vectors/clients.

    python tools/sync_client_vectors.py <path to bam.protocol>

They are kept apart from tests/vectors because they can come from a commit that isn't on bam.protocol's main branch
yet (an open pull request). Check that commit out, run this, and it records the commit in
tests/vectors/clients/SOURCE.md. The checkout must have no uncommitted changes under spec/vectors.
"""
import os
import subprocess
import sys

NAMES = ("client-statement.json", "service-description.json")


def main(source):
    vectors = os.path.join(source, "spec", "vectors")
    if subprocess.run(["git", "-C", source, "status", "--porcelain", "--", "spec/vectors"],
                      capture_output=True, text=True, check=True).stdout.strip():
        raise SystemExit("spec/vectors has uncommitted changes; commit them first.")
    commit = subprocess.run(["git", "-C", source, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    on_main = subprocess.run(["git", "-C", source, "merge-base", "--is-ancestor", "HEAD", "origin/bam_protocol"],
                             capture_output=True).returncode == 0
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "vectors", "clients")
    os.makedirs(target, exist_ok=True)
    for name in NAMES:
        with open(os.path.join(vectors, name), "rb") as handle:
            data = handle.read().replace(b"\r\n", b"\n")
        with open(os.path.join(target, name), "wb") as handle:
            handle.write(data)
    with open(os.path.join(target, "SOURCE.md"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(SOURCE % (commit, "on bam.protocol's main branch (`bam_protocol`)" if on_main
                               else "not on bam.protocol's main branch yet (an open pull request)")
                     + "".join("- `%s`\n" % name for name in NAMES))
    print("copied", len(NAMES), "files from", commit)


SOURCE = """# Where these files come from

Copied from `spec/vectors` in https://github.com/BryanApellanes/bam.protocol at commit
`%s`, %s, by `tools/sync_client_vectors.py`. Do not edit them here. `spec/vectors/README.md` there, under
"Service descriptions and client statements", says what each part pins.

"""

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
