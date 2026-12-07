"""Test that `consume mempool` runs the mempool consumer."""

from pathlib import Path

import execution_testing
from execution_testing.cli.pytest_commands.consume import (
    consume,
    create_consume_command,
    get_command_logic_test_paths,
)


def test_the_command_runs_the_consumer_with_its_own_plugins() -> None:
    """Its test file and ini exist, and the ini loads the mempool plugin."""
    assert "mempool" in consume.commands
    paths = get_command_logic_test_paths("mempool")
    command = create_consume_command(
        command_logic_test_paths=paths, is_hive=True, command_name="mempool"
    )
    package = Path(execution_testing.__file__).parent
    assert [(package / path).name for path in paths] == ["test_pool.py"]
    assert all((package / path).is_file() for path in paths)
    ini = command.config_path.read_text()
    assert command.config_path.name == "pytest-mempool.ini"
    for plugin in ("mempool.plugin", "pytest_hive.pytest_hive", "help.help"):
        assert f"plugins.{plugin}" in ini
    assert "consume.consume" not in ini
