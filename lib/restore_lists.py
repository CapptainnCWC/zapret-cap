"""Restore editable lists while applying changes to the shipped domain lists."""
from pathlib import Path
import shutil
import sys


def restore(defaults, saved):
    names = ("list-general.txt", "list-google.txt")
    stock = {name: (defaults / name).read_bytes() for name in names}
    if saved.is_dir():
        shutil.copytree(saved, defaults, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("list-direct-default.txt", ".stock"))
    snapshot = defaults / ".stock"
    snapshot.mkdir(exist_ok=True)
    for name, raw in stock.items():
        path = defaults / name
        new = raw.decode().splitlines()
        previous = saved / ".stock" / name
        if previous.is_file():
            old = set(previous.read_text().splitlines())
        else:
            # First upgrade from 1.4.4: googlevideo.com was added to list-general.
            old = set(new)
            if name == "list-general.txt":
                old.discard("googlevideo.com")
        current = path.read_text().splitlines()
        removed = old - set(new)
        merged = [line for line in current if line not in removed]
        seen = set(current) | old
        merged.extend(line for line in new if line not in seen)
        if merged != current:
            path.write_text("\n".join(merged) + "\n")
        (snapshot / name).write_bytes(raw)


if __name__ == "__main__":
    restore(Path(sys.argv[1]), Path(sys.argv[2]))
