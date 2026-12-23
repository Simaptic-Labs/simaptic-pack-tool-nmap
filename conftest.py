import importlib.util
import sys
from pathlib import Path

import simaptic

SIMAPTIC_ROOT = Path(simaptic.__file__).resolve().parents[2]
PACK_DIR = Path(__file__).resolve().parent / "pack"


def _load(name, path, *, package_dir=None):
    spec = importlib.util.spec_from_file_location(
        name,
        path,
        submodule_search_locations=[str(package_dir)] if package_dir else None,
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)


_load("simaptic_root_conftest", SIMAPTIC_ROOT / "conftest.py")
_load("tool_nmap_pack", PACK_DIR / "__init__.py", package_dir=PACK_DIR)

pytest_plugins = ["simaptic_root_conftest", "simaptic.test.conftest"]
