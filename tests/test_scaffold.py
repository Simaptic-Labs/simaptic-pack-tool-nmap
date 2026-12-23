from pathlib import Path

from simaptic.server.core.plugin_validation import validate_plugin_dir

PACK_DIR = Path(__file__).resolve().parent.parent / "pack"
REPO = PACK_DIR.parent


def test_manifest_validates():
    config = validate_plugin_dir(PACK_DIR)
    assert (config.name, config.main, config.plugin_api) == (
        "tool-nmap",
        "plugin.py",
        1,
    )


def test_simaptic_fixtures_reachable(main):
    assert main.listenersv2.get_active_listener_by_name("new-listener-1")


def test_readme_records_prerequisites():
    text = (REPO / "README.md").read_text()
    for needle in ("nmap", "proxychains", "8.0.0", "admin", "-sT"):
        assert needle in text
