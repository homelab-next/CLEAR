"""CLEAR takes no action: no module but llm.py and build.py may reach a network or start a process."""
import ast
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "attackclear"
# these two, directly in the package, and nothing else
ALLOWED = ("llm.py", "build.py")
# the plan's list, and the other ways of the standard library to the same two things
FORBIDDEN = frozenset({
    "urllib", "http", "socket", "subprocess", "ssl", "ftplib", "smtplib", "asyncio", "ctypes",
    "_ctypes", "_posixsubprocess", "_socket", "_ssl", "builtins", "concurrent", "imaplib", "importlib",
    "multiprocessing", "nt", "poplib", "posix", "pty", "socketserver", "webbrowser", "wsgiref", "xmlrpc"})
OS_CALLS = frozenset({"system", "popen", "startfile", "fork", "forkpty", "kill", "killpg"})
BUILTINS = frozenset({"__import__", "eval", "exec"})


def _acting(name):
    """Whether os.<name> starts, replaces or signals a process."""
    return name in OS_CALLS or name.startswith(("exec", "spawn", "posix_spawn"))


def faults(path):
    """What in one Python file could act: a list of "<line>: <what>"."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    found = []
    # every name the os module is bound to, and the places where it is used as os.<something>
    os_names = {"os"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
                         if a.name == "os" and a.asname}
    bases = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(node.lineno, f"imports {a.name.split('.')[0]}") for a in node.names
                      if a.name.split(".")[0] in FORBIDDEN]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            root = node.module.split(".")[0]
            if root in FORBIDDEN:
                found.append((node.lineno, f"imports {root}"))
            elif root == "os":
                found += [(node.lineno, f"imports os.{a.name}") for a in node.names if _acting(a.name) or a.name == "*"]
        elif isinstance(node, ast.Attribute):
            base = node.value
            name = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else None
            if name in os_names and _acting(node.attr):
                found.append((node.lineno, f"uses os.{node.attr}"))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in BUILTINS:
                found.append((node.lineno, f"uses {node.id}"))
            elif node.id in os_names and id(node) not in bases:
                # os handed on as a value: what is done with it cannot be seen here
                found.append((node.lineno, "passes os on"))
    return [f"{line}: {what}" for line, what in sorted(found)]


def package_faults(package):
    return [f"{path.relative_to(package)}:{fault}" for path in sorted(package.rglob("*.py"))
            if not (path.parent == package and path.name in ALLOWED) for fault in faults(path)]


class NoAction(unittest.TestCase):
    def found(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "planted.py"
            path.write_text(source, encoding="utf-8")
            return faults(path)

    def test_the_package_imports_nothing_from_tools(self):
        for path in sorted(PACKAGE.rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) and node.level == 0 else []
                self.assertEqual([n for n in names if n.split(".")[0] in ("tools", "refcache", "fetch")], [], path)

    def test_the_package_cannot_act(self):
        self.assertTrue(list(PACKAGE.glob("*.py")))
        self.assertEqual(package_faults(PACKAGE), [])

    def test_a_planted_import_is_found(self):
        self.assertEqual(self.found("import subprocess\n"), ["1: imports subprocess"])

    def test_every_forbidden_library_and_form_of_import(self):
        for name in ("urllib", "http", "socket", "subprocess", "ssl", "ftplib", "smtplib", "asyncio", "ctypes",
                     "multiprocessing", "socketserver", "importlib"):
            for source in (f"import {name}\n", f"import {name}.part as x\n", f"from {name} import part\n",
                           f"def f():\n    from {name}.part import other\n"):
                with self.subTest(source=source):
                    self.assertTrue(self.found(source))

    def test_every_forbidden_call_on_os(self):
        for source in ("import os\nos.system('x')\n", "import os\nos.popen('x')\n", "import os\nos.execv('x', [])\n",
                       "import os\nos.spawnl(0, 'x')\n", "import os as o\no.system('x')\n",
                       "from os import system\n", "from os import execvp as run\n", "import os\nrun = os.system\n",
                       "import os\nos.posix_spawn('x', [], {})\n", "import os\nos.fork()\n",
                       "import os\ngetattr(os, 'system')\n", "__import__('socket')\n", "eval('1')\n", "exec('1')\n"):
            with self.subTest(source=source):
                self.assertTrue(self.found(source))

    def test_harmless_code_passes(self):
        self.assertEqual(self.found("import os\nimport json, re\nfrom pathlib import Path\nos.environ.get('A')\n"
                                    "re.compile('x').search('y')\nfrom . import model\nfrom .model import same\n"), [])

    def test_only_the_two_named_modules_are_let_through(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)
            (package / "sub").mkdir()
            for name in ("llm.py", "build.py", "other.py", "sub/build.py"):
                (package / name).write_text("import socket\n", encoding="utf-8")
            self.assertEqual(package_faults(package),
                             ["other.py:1: imports socket", "sub/build.py:1: imports socket"])


if __name__ == "__main__":
    unittest.main()
