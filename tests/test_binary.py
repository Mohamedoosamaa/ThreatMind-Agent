import os
import struct
import time
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

from treatmind_security_engine.core import ExecutionStatus, PluginManager, SecurityOrchestrator
from treatmind_security_engine.scanners.binary import (
    AngrAnalyzer, BINARY_ANALYZERS, CapstoneAnalyzer, ConstructAnalyzer, FridaAnalyzer,
    KeystoneAnalyzer, LIEFAnalyzer, PEAnalyzer, PwntoolsAnalyzer, RopperAnalyzer,
    UnicornAnalyzer, register_binary_plugins,
)
from treatmind_security_engine.targets import BinaryTarget


def pe_fixture(path):
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0x65000000, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<I", data, opt + 20, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<I", data, opt + 56, 0x2000)
    struct.pack_into("<I", data, opt + 60, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<H", data, opt + 70, 0x140)
    struct.pack_into("<Q", data, opt + 72, 0x100000)
    struct.pack_into("<Q", data, opt + 80, 0x1000)
    struct.pack_into("<Q", data, opt + 88, 0x100000)
    struct.pack_into("<Q", data, opt + 96, 0x1000)
    struct.pack_into("<I", data, opt + 108, 16)
    sec = opt + 0xF0
    data[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", data, sec + 8, 0x20, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    data[0x200:0x206] = b"\xb8\x01\x00\x00\x00\xc3"
    path.write_bytes(data)
    return path


def elf_fixture(path):
    ident = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + bytes(7)
    phoff = 64
    code_offset = 120
    entry = 0x400000 + code_offset
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, entry, phoff, 0, 0, 64, 56, 1, 64, 0, 0)
    content = header + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 126, 126, 0x1000)
    content += bytes(code_offset - len(content)) + b"\xb8\x2a\x00\x00\x00\xc3"
    path.write_bytes(content)
    return path


def target(path, architecture=None, max_file_size_bytes=None):
    return BinaryTarget(str(path), "binary", [str(path)], architecture=architecture, max_file_size_bytes=max_file_size_bytes)


def test_binary_target_metadata_hash_scope_and_file_limit(tmp_path):
    sample = elf_fixture(tmp_path / "sample.elf")
    item = target(sample)
    item.validate()
    assert item.file_format == "ELF" and item.file_name == "sample.elf"
    assert item.file_size == sample.stat().st_size and len(item.sha256) == 64
    with pytest.raises(ValueError, match="maximum size"):
        target(sample, max_file_size_bytes=8).validate()
    with pytest.raises(ValueError, match="existing regular file"):
        target(tmp_path / "missing.bin").validate()


def test_pefile_reads_synthetic_pe_and_flags_wx_section(tmp_path):
    pytest.importorskip("pefile")
    sample = pe_fixture(tmp_path / "sample.exe")
    # Make the section writable and executable as a controlled policy fixture.
    data = bytearray(sample.read_bytes()); section = 0x188
    struct.pack_into("<I", data, section + 36, 0xE0000020); sample.write_bytes(data)
    scanner = PEAnalyzer(); scanner.initialize(target(sample)); result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.target.architecture == "x86_64"
    assert any(f.title == "PE section is writable and executable" for f in result.findings)
    assert "sha256" in result.findings[0].evidence
    lief = LIEFAnalyzer(); lief.initialize(scanner.target); lief_result = lief.run_scan()
    assert lief_result.status is ExecutionStatus.COMPLETED
    assert lief.raw_results["format"] == "PE"


def test_lief_capstone_and_construct_on_synthetic_elf(tmp_path):
    pytest.importorskip("lief")
    pytest.importorskip("capstone")
    pytest.importorskip("construct")
    sample = elf_fixture(tmp_path / "sample.elf")
    item = target(sample, architecture="x86_64"); item.validate()
    lief_scanner = LIEFAnalyzer(); lief_scanner.initialize(item); lief_result = lief_scanner.run_scan()
    assert lief_result.status is ExecutionStatus.COMPLETED
    assert lief_scanner.target.file_format == "ELF"
    disasm = CapstoneAnalyzer(); disasm.initialize(item); result = disasm.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert disasm.raw_results["instruction_count"] > 0
    assert disasm.raw_results["instructions"][0]["mnemonic"] == "mov"
    schema = ConstructAnalyzer(); schema.initialize(item); result = schema.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert schema.raw_results["header"]["endianness"] == "little"


def test_keystone_encodes_only_approved_benign_sample(tmp_path):
    pytest.importorskip("keystone")
    sample = tmp_path / "sample.raw"; sample.write_bytes(b"\x90")
    item = target(sample, architecture="x86_64"); item.validate()
    scanner = KeystoneAnalyzer("nop; ret"); scanner.initialize(item); result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["encoding_hex"] == "90c3"
    denied = KeystoneAnalyzer("int 0x80"); denied.initialize(item)
    assert denied.run_scan().status is ExecutionStatus.FAILED


def test_pwntools_and_angr_static_elf_analysis(tmp_path):
    pytest.importorskip("pwn")

    try:
        import angr
    except Exception as exc:
        pytest.skip(
            f"angr unavailable in this environment: "
            f"{type(exc).__name__}: {exc}"
        )

    sample = elf_fixture(tmp_path / "sample.elf")
    item = target(sample, architecture="x86_64")
    item.validate()

    pwn = PwntoolsAnalyzer()
    pwn.initialize(item)
    pwn_result = pwn.run_scan()
    assert pwn_result.status is ExecutionStatus.COMPLETED, pwn_result.message
    assert pwn.raw_results["architecture"] == "amd64"

    angr_scanner = AngrAnalyzer()
    angr_scanner.initialize(item)
    angr_result = angr_scanner.run_scan()
    assert angr_result.status is ExecutionStatus.COMPLETED, angr_result.message
    assert "cfg_node_count" in angr_scanner.raw_results
    assert angr_scanner.raw_results["synthetic_symbolic_steps"] == 2
    assert angr_scanner.raw_results["memory_limit_mb"] <= 4096

def test_unicorn_emulates_only_supplied_synthetic_code(tmp_path):
    pytest.importorskip("unicorn")
    sample = tmp_path / "sample.raw"; sample.write_bytes(b"not-emulated")
    item = target(sample, architecture="x86_64"); item.validate()
    scanner = UnicornAnalyzer(code=b"\xb8\x2a\x00\x00\x00", architecture="x86_64")
    scanner.initialize(item); result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["registers"]["ax"] == 42
    assert scanner.raw_results["code_bytes"] == 5


def _modules(monkeypatch, **available):
    """Pin optional-module availability so the test does not depend on what is installed."""
    import treatmind_security_engine.scanners.binary as binary_module
    real = binary_module._module_available
    monkeypatch.setattr(binary_module, "_module_available",
                        lambda name: available[name] if name in available else real(name))


@pytest.mark.parametrize("installed", [False, True])
def test_ropper_dependency_check_with_ropper_absent_or_present(monkeypatch, tmp_path, installed):
    # Phase 26 (P2-01): previously this asserted ropper was missing, which failed
    # wherever ropper is installed (pyproject installs it on Python < 3.14).
    _modules(monkeypatch, ropper=installed)
    sample = elf_fixture(tmp_path / "sample.elf")
    item = target(sample); item.validate()
    ropper = RopperAnalyzer(); ropper.initialize(item)
    ok, message = ropper.check_dependencies()
    if installed:
        assert ok and message == ""
    else:
        assert not ok and "ropper" in message.lower()


def test_frida_fails_closed_without_isolation_whether_or_not_frida_is_installed(monkeypatch, tmp_path):
    sample = elf_fixture(tmp_path / "sample.elf")
    item = target(sample); item.validate()
    monkeypatch.delenv("TREATMIND_FRIDA_ISOLATED", raising=False)
    monkeypatch.delenv("TREATMIND_FRIDA_PROCESS", raising=False)
    _modules(monkeypatch, frida=True)
    frida = FridaAnalyzer(); frida.initialize(item)
    ok, message = frida.check_dependencies()
    assert not ok and message.startswith("CONFIG:")
    _modules(monkeypatch, frida=False)
    ok, message = frida.check_dependencies()
    assert not ok and "frida" in message.lower()


def test_ropper_static_gadget_inventory_with_mocked_service(monkeypatch, tmp_path):
    import treatmind_security_engine.scanners.binary as binary_module
    class Gadget:
        address = 0x401000
        def __str__(self): return "nop; ret"
    class Service:
        CACHE_FOLDER = "mock-ropper-cache"
        def __init__(self, options):
            self.options = options
            self.container = SimpleNamespace(loader=SimpleNamespace(fileName="sample.elf"), gadgets=[Gadget()])
            self.files = [self.container]
        def addFile(self, path): self.path = path
        def loadGadgetsFor(self): pass
        def getFileFor(self, name): return self.container if name == "sample.elf" else None
    fake = SimpleNamespace(RopperService=Service)
    monkeypatch.setitem(sys.modules, "ropper", fake)
    monkeypatch.setattr(binary_module, "_module_available", lambda name: True)
    sample = elf_fixture(tmp_path / "sample.elf")
    scanner = RopperAnalyzer(); scanner.initialize(target(sample)); result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["gadget_count"] == 1
    assert scanner.raw_results["gadgets"][0]["address"] == 0x401000


def test_frida_exact_authorized_process_metadata_is_mocked_not_attached(monkeypatch, tmp_path):
    import treatmind_security_engine.scanners.binary as binary_module
    process = SimpleNamespace(pid=4321, name="TreatMindIsolatedDemo")
    device = SimpleNamespace(enumerate_processes=lambda: [process, SimpleNamespace(pid=12, name="unrelated.exe")])
    fake_frida = SimpleNamespace(get_local_device=lambda: device)
    monkeypatch.setitem(sys.modules, "frida", fake_frida)
    monkeypatch.setattr(binary_module, "_module_available", lambda name: True)
    monkeypatch.setenv("TREATMIND_FRIDA_ISOLATED", "1")
    monkeypatch.setenv("TREATMIND_FRIDA_PROCESS", "TreatMindIsolatedDemo")
    sample = elf_fixture(tmp_path / "sample.elf")
    scanner = FridaAnalyzer(); scanner.initialize(target(sample)); result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["authorized_processes"] == [{"pid": 4321, "name": "TreatMindIsolatedDemo"}]
    assert scanner.raw_results["instrumentation_attached"] is False
    assert scanner.check_dependencies() == (True, "")


def test_malformed_binary_plugin_registration_and_orchestration(tmp_path):
    bad = tmp_path / "bad.exe"; bad.write_bytes(b"MZ" + bytes(100))
    item = target(bad)
    with pytest.raises(ValueError, match="malformed PE"):
        item.validate()
    scanner = PEAnalyzer(); scanner.initialize(item)
    assert scanner.run_scan().status is ExecutionStatus.FAILED
    raw = tmp_path / "sample.raw"; raw.write_bytes(b"\x90\xc3")
    item = target(raw, architecture="x86_64"); item.validate()
    manager = register_binary_plugins(PluginManager())
    assert len(manager.names()) == 10
    result = SecurityOrchestrator(manager).assess(item)
    assert len(result.executions) == 10
    assert next(x for x in result.executions if x.tool == "pefile").status is ExecutionStatus.SKIPPED
    assert next(x for x in result.executions if x.tool == "pwntools").status is ExecutionStatus.SKIPPED
