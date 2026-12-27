from __future__ import annotations

import hashlib
import io
import urllib.error
from pathlib import Path
from unittest.mock import Mock
from unittest.mock import patch

import pytest


async def test_install_ghidra(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import pwndbg.commands.decompiler_integration as di

    monkeypatch.setenv("HOME", str(tmp_path))
    script = tmp_path / "ghidra_scripts" / "d2d_server.py"
    data = b"test script"
    monkeypatch.setattr(di, "ghidra_script_sha256", hashlib.sha256(data).hexdigest())

    with (
        patch("urllib.request.urlopen") as download,
        patch.object(di, "check_decomp2dbg_version") as check_version,
    ):
        download.side_effect = [
            urllib.error.URLError("offline"),
            io.BytesIO(b"invalid"),
            io.BytesIO(data),
        ]
        di.install("ghidra")
        assert not script.exists()
        di.install("ghidra")
        assert not script.exists()
        di.install("ghidra")
        assert script.read_bytes() == data
        assert download.call_args.args[0].endswith(
            f"/{di.ghidra_d2d_revision}/decomp2dbg/d2d_server.py"
        )
        di.install("ghidra")
        script.write_bytes(b"custom")
        di.install("ghidra")
        assert script.read_bytes() == b"custom"
        script.unlink()
        script.symlink_to(tmp_path / "missing")
        di.install("ghidra")
        assert script.is_symlink() and not script.exists()
        assert download.call_count == 3
        check_version.assert_not_called()


async def test_ghidra_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    import pwndbg.commands.decompiler_integration as di
    import pwndbg.dintegration as integration

    server = Mock()
    server.binary_path.return_value = "/test"
    server.versions.return_value = {"name": "ghidra", "version": "pyhidra", "python": "3.13"}
    manager = integration.IntegrationManager()
    monkeypatch.setattr(integration, "manager", manager)
    monkeypatch.setattr(integration, "manual_binary_address", 0x400000)
    with (
        patch("xmlrpc.client.ServerProxy", return_value=server),
        patch.dict("sys.modules", {"decomp2dbg": None}) as modules,
    ):
        di.connect(also_sync=False)
        assert manager.decompiler_id() == integration.DecompilerID.GHIDRA
        server.versions.return_value = {"name": "ida", "version": "test"}
        di.connect(also_sync=False)
        assert not manager.is_connected()

        for name in ("ida", "binaryninja", "angr"):
            server.versions.return_value = {"name": name, "version": "test"}
            modules["decomp2dbg"] = Mock(__version__="3.14.1")
            di.connect(also_sync=False)
            assert manager.is_connected()
            modules["decomp2dbg"] = Mock(__version__="4.0.3")
            di.connect(also_sync=False)
            assert not manager.is_connected()


async def test_pyghidra_responses(monkeypatch: pytest.MonkeyPatch) -> None:
    import pwndbg.dintegration as integration

    monkeypatch.setattr(integration, "manual_binary_address", 0x400000)
    server = Mock()
    server.binary_path.return_value = "/test"
    server.versions.return_value = {"name": "ghidra", "version": "pyhidra"}
    server.function_data.return_value = {
        "stack_vars": [],
        "reg_vars": [
            {"name": "weight", "type": "double", "reg_name": "arg0"},
            {"name": "count", "type": "int", "reg_name": "arg1"},
            {"name": "c", "type": "int", "reg_name": "x2"},
        ],
    }
    conn = integration.DecompilerConnection(server)
    variables = conn.function_data(0x400010)
    assert variables is not None
    assert [v.reg_name for v in variables.reg_vars] == ["x2"]

    for line, expected in [(3, 2), (1, 1), (0, 0), (None, -1)]:
        server.decompile.return_value = {
            "func_name": "f",
            "decompilation": ["", "int f(int a) {", "  return a;", "}"],
            "curr_line": line,
        }
        result = conn.decompile(0x400010)
        assert result is not None and result.curr_line == expected
        server.decompile.assert_called_with(0x10)

    server.decompile.return_value["curr_line"] = 3
    for name in ("ghidra", "ida", "binaryninja", "angr"):
        server.versions.return_value = {"name": name, "version": "11.3.1"}
        conn = integration.DecompilerConnection(server)
        result = conn.decompile(0x400010)
        assert result is not None and result.curr_line == 3
        variables = conn.function_data(0x400010)
        assert variables is not None
        assert [v.reg_name for v in variables.reg_vars] == ["arg0", "arg1", "x2"]
