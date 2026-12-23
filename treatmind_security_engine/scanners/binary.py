"""Bounded, offline-first binary analysis adapters. Untrusted files are never executed."""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import struct
import tempfile
import time
from pathlib import Path

from ..core.base_scanner import BaseScanner
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..targets import BinaryTarget


MAX_CODE_BYTES = 65536
MAX_INSTRUCTIONS = 5000
MAX_GADGETS = 100
SAFE_ASSEMBLY = {"nop", "int3", "ret", "mov eax, 1", "add eax, 1", "xor eax, eax", "nop; ret"}
ARCHES = {
    "x86": ("x86", 32), "i386": ("x86", 32), "i686": ("x86", 32),
    "x64": ("x86", 64), "x86_64": ("x86", 64), "amd64": ("x86", 64),
    "arm": ("arm", 32), "armv7": ("arm", 32), "aarch64": ("arm64", 64), "arm64": ("arm64", 64),
    "mips": ("mips", 32), "mips64": ("mips", 64),
}
PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0xAA64: "aarch64"}
ELF_MACHINES = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips"}


def _module_available(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


class BinaryScanner(BaseScanner):
    supported_target_types = {"binary"}
    module = ""
    formats: set[str] = set()

    def validate_target(self, target):
        super().validate_target(target)
        if not isinstance(target, BinaryTarget):
            raise ValueError("binary analysis requires BinaryTarget")

    def check_dependencies(self):
        if self.formats and self.target.file_format not in self.formats:
            return False, f"SKIP: {self.target.file_format} format is not compatible with {self.name}."
        if not _module_available(self.module):
            return False, f"Install the optional Python dependency '{self.module}' to enable {self.name}."
        return True, ""

    def _read(self, limit=MAX_CODE_BYTES):
        limit_bytes = self.target.max_file_size_bytes or int(os.getenv("TREATMIND_MAX_BINARY_BYTES", str(100 * 1024 * 1024)))
        if self.target.file_size > limit_bytes:
            raise ValueError("binary exceeds configured size limit")
        with Path(self.target.identifier).open("rb") as stream:
            return stream.read(limit)

    def _identity(self):
        return {"file_name": self.target.file_name, "sha256": self.target.sha256, "format": self.target.file_format, "architecture": self.target.architecture}

    def _finding(self, title, description, severity=Severity.INFORMATIONAL, evidence=None, classification="observation", confidence=0.9):
        evidence = {**self._identity(), **(evidence or {})}
        return Finding(title, description, self.target.target_id, self.name, severity, evidence=evidence,
                       recommendation="Review this static observation in the context of the software's intended behavior.",
                       confidence=confidence, classification=classification)

    def _result(self, started, data, findings=(), message="Static analysis completed; the input binary was not executed."):
        data = {**self._identity(), **data}
        self.raw_results = data
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, message, list(findings), round(time.perf_counter() - started, 4), data)

    def _failed(self, started, exc):
        return ToolExecution(self.name, ExecutionStatus.FAILED, f"{self.name} could not safely analyze the file ({type(exc).__name__}).", duration_seconds=round(time.perf_counter() - started, 4))

    def parse_results(self, raw):
        return raw

    def generate_findings(self, parsed):
        return parsed.get("findings", [])


class PEAnalyzer(BinaryScanner):
    name = "pefile"
    module = "pefile"
    formats = {"PE"}

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            import pefile
            pe = pefile.PE(self.target.identifier, fast_load=False)
            machine = PE_MACHINES.get(pe.FILE_HEADER.Machine, f"unknown:0x{pe.FILE_HEADER.Machine:x}")
            self.target.architecture = self.target.architecture or machine
            sections = []
            findings = []
            for section in pe.sections:
                name = section.Name.rstrip(b"\0").decode("ascii", errors="replace")
                flags = int(section.Characteristics)
                executable = bool(flags & 0x20000000)
                writable = bool(flags & 0x80000000)
                item = {"name": name, "virtual_size": int(section.Misc_VirtualSize), "raw_size": int(section.SizeOfRawData), "readable": bool(flags & 0x40000000), "writable": writable, "executable": executable}
                sections.append(item)
                if writable and executable:
                    findings.append(self._finding("PE section is writable and executable", "A PE section has both write and execute characteristics; this is a configuration observation, not proof of exploitability.", Severity.MEDIUM, {"section": name, "characteristics": flags}, "configuration_warning", 0.96))
                if not re.fullmatch(r"[.A-Za-z0-9_$-]{1,8}", name):
                    findings.append(self._finding("Unusual PE section name", "A section name contains unusual characters or length.", Severity.LOW, {"section": name}))
            imports = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode(errors="replace") if entry.dll else ""
                symbols = [x.name.decode(errors="replace") if x.name else f"ordinal:{x.ordinal}" for x in entry.imports[:100]]
                imports.append({"dll": dll, "symbols": symbols})
            sensitive_names = {"virtualalloc", "virtualprotect", "createremotethread", "writeprocessmemory", "winexec", "shellexecutea", "shellexecutew", "system", "execve", "ptrace"}
            suspicious_imports = sorted({name for item in imports for name in item["symbols"] if name.casefold() in sensitive_names})
            if suspicious_imports:
                findings.append(self._finding("Potentially sensitive PE imports", "The binary imports APIs that can also be used by legitimate software; review their call sites and purpose.", Severity.LOW, {"symbols": suspicious_imports[:30]}, "potential_risk", 0.65))
            exports = []
            for entry in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])[:1000]:
                exports.append({"name": entry.name.decode(errors="replace") if entry.name else None, "ordinal": int(entry.ordinal), "address": int(entry.address)})
            security = getattr(pe, "DIRECTORY_ENTRY_SECURITY", None)
            dll_chars = int(pe.OPTIONAL_HEADER.DllCharacteristics)
            if not dll_chars & 0x40:
                findings.append(self._finding("PE ASLR is not enabled", "The PE DllCharacteristics do not declare dynamic base support; this is a hardening observation.", Severity.LOW, {"aslr_enabled": False}, "configuration_warning", 0.95))
            if not dll_chars & 0x100:
                findings.append(self._finding("PE DEP is not enabled", "The PE DllCharacteristics do not declare NX compatibility; this is a hardening observation.", Severity.LOW, {"dep_enabled": False}, "configuration_warning", 0.95))
            if not security:
                findings.append(self._finding("PE security directory is absent", "No Authenticode security directory was found in the PE data directories; signature trust was not evaluated.", Severity.INFORMATIONAL, {"security_directory_present": False}, "observation", 0.8))
            data = {"architecture": machine, "dos_header": {"magic": pe.DOS_HEADER.e_magic, "pe_offset": pe.DOS_HEADER.e_lfanew}, "nt_header": {"signature_valid": pe.NT_HEADERS.Signature == 0x4550, "machine": machine, "timestamp": int(pe.FILE_HEADER.TimeDateStamp), "characteristics": int(pe.FILE_HEADER.Characteristics)}, "optional_header": {"magic": int(pe.OPTIONAL_HEADER.Magic), "entry_point_rva": int(pe.OPTIONAL_HEADER.AddressOfEntryPoint), "image_base": int(pe.OPTIONAL_HEADER.ImageBase), "subsystem": int(pe.OPTIONAL_HEADER.Subsystem), "dll_characteristics": dll_chars}, "sections": sections, "imports": imports, "exports": exports, "dependencies": [x["dll"] for x in imports], "entry_point": int(pe.OPTIONAL_HEADER.AddressOfEntryPoint), "timestamp": int(pe.FILE_HEADER.TimeDateStamp), "resource_count": len(getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", [])), "security_directory_present": bool(security), "security_directory_size": int(getattr(getattr(security, "struct", None), "Size", 0)), "aslr_enabled": bool(dll_chars & 0x40), "dep_enabled": bool(dll_chars & 0x100), "findings": findings}
            pe.close()
            return self._result(started, data, findings)
        except Exception as exc:
            return self._failed(started, exc)


class LIEFAnalyzer(BinaryScanner):
    name = "lief"
    module = "lief"
    formats = {"PE", "ELF", "Mach-O"}

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            import lief
            binary = lief.parse(self.target.identifier)
            if binary is None:
                raise ValueError("LIEF did not recognize a supported binary")
            def names(values, attr="name", limit=1000):
                return [str(getattr(x, attr, x)) for x in list(values)[:limit]]
            fmt = self.target.file_format
            arch = str(getattr(binary.header, "machine_type", getattr(binary.header, "machine", "unknown")))
            self.target.architecture = self.target.architecture or arch
            sections = []
            for section in list(getattr(binary, "sections", []))[:2000]:
                characteristics = int(getattr(section, "characteristics", getattr(section, "flags", 0)))
                executable = False
                writable = False
                section_enum = getattr(section, "CHARACTERISTICS", None)
                if section_enum is not None and hasattr(section, "has_characteristic"):
                    try:
                        executable = bool(section.has_characteristic(section_enum.MEM_EXECUTE))
                        writable = bool(section.has_characteristic(section_enum.MEM_WRITE))
                    except (AttributeError, TypeError):
                        pass
                else:
                    executable = bool(characteristics & 0x4)
                    writable = bool(characteristics & 0x1)
                sections.append({"name": str(section.name), "virtual_address": int(getattr(section, "virtual_address", 0)), "size": int(getattr(section, "size", 0)), "executable": executable, "writable": writable})
            libraries = names(getattr(binary, "libraries", []))
            imports = names(getattr(binary, "imported_functions", []))
            exports = names(getattr(binary, "exported_functions", []))
            symbols = names(getattr(binary, "symbols", []), limit=2000)
            segments = [{"type": str(getattr(x, "type", "")), "virtual_address": int(getattr(x, "virtual_address", 0)), "virtual_size": int(getattr(x, "virtual_size", 0))} for x in list(getattr(binary, "segments", []))[:1000]]
            entry = int(getattr(binary, "entrypoint", 0))
            return self._result(started, {"format": fmt, "architecture": arch, "sections": sections, "segments": segments, "imports": imports[:2000], "exports": exports[:2000], "symbols": symbols, "dependencies": libraries, "entry_point": entry, "metadata": {"has_entrypoint": entry != 0}, "findings": []})
        except Exception as exc:
            return self._failed(started, exc)


def _code_window(target, limit=MAX_CODE_BYTES):
    path = Path(target.identifier)
    if target.file_format == "PE":
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        offset = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        pe.close()
        with path.open("rb") as stream:
            stream.seek(offset)
            return stream.read(limit), offset
    if target.file_format in {"ELF", "Mach-O"} and _module_available("lief"):
        import lief
        binary = lief.parse(str(path))
        entry = int(getattr(binary, "entrypoint", 0))
        for collection_name in ("sections", "segments"):
            for section in getattr(binary, collection_name, []):
                start = int(getattr(section, "virtual_address", 0))
                size = int(getattr(section, "size", getattr(section, "virtual_size", 0)))
                if start <= entry < start + size:
                    content = bytes(section.content)
                    offset = entry - start
                    return content[offset:offset + limit], entry
    with path.open("rb") as stream:
        return stream.read(limit), 0


class CapstoneAnalyzer(BinaryScanner):
    name = "capstone"
    module = "capstone"
    formats = {"PE", "ELF", "Mach-O", "raw"}

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            import capstone
            arch_name = (self.target.architecture or "").casefold()
            arch_name = arch_name or {"PE": "x86_64", "ELF": "x86_64", "Mach-O": "aarch64"}.get(self.target.file_format, "")
            if arch_name not in ARCHES:
                raise ValueError("set an explicit supported architecture for disassembly")
            arch, bits = ARCHES[arch_name]
            cap_arch = {"x86": capstone.CS_ARCH_X86, "arm": capstone.CS_ARCH_ARM, "arm64": capstone.CS_ARCH_ARM64, "mips": capstone.CS_ARCH_MIPS}[arch]
            mode = {("x86", 32): capstone.CS_MODE_32, ("x86", 64): capstone.CS_MODE_64, ("arm", 32): capstone.CS_MODE_ARM, ("arm64", 64): capstone.CS_MODE_ARM, ("mips", 32): capstone.CS_MODE_MIPS32, ("mips", 64): capstone.CS_MODE_MIPS64}[(arch, bits)]
            code, base = _code_window(self.target, min(MAX_CODE_BYTES, int(os.getenv("TREATMIND_DISASSEMBLY_BYTES", str(MAX_CODE_BYTES)))))
            limit = min(MAX_INSTRUCTIONS, max(1, int(os.getenv("TREATMIND_DISASSEMBLY_INSTRUCTIONS", str(MAX_INSTRUCTIONS)))))
            decoder = capstone.Cs(cap_arch, mode); decoder.detail = False
            instructions = []
            for ins in decoder.disasm(code, base, count=limit):
                instructions.append({"address": int(ins.address), "mnemonic": ins.mnemonic, "operands": ins.op_str})
            controls = [i for i in instructions if i["mnemonic"].lower().startswith(("j", "call", "ret", "b", "cb", "tb"))]
            return self._result(started, {"architecture": arch_name, "instruction_count": len(instructions), "instructions": instructions, "control_flow_instructions": controls, "bytes_examined": len(code), "instruction_limit": limit, "findings": []})
        except Exception as exc:
            return self._failed(started, exc)


class KeystoneAnalyzer(BinaryScanner):
    name = "keystone"
    module = "keystone"
    formats = {"PE", "ELF", "Mach-O", "raw"}

    def __init__(self, assembly=None):
        self.assembly = assembly if assembly is not None else os.getenv("TREATMIND_ASSEMBLY")

    def check_dependencies(self):
        ok, message = super().check_dependencies()
        if ok and not self.assembly:
            return False, "CONFIG: Provide a benign assembly sample through TREATMIND_ASSEMBLY or the analyzer constructor."
        return ok, message

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            import keystone
            source = self.assembly.strip().lower()
            if len(source) > 128 or source not in SAFE_ASSEMBLY:
                raise ValueError("only short, explicitly approved benign instructions are accepted")
            arch_name = (self.target.architecture or "x86_64").casefold()
            arch, bits = ARCHES[arch_name]
            if arch != "x86":
                raise ValueError("benign encoding utility currently supports x86/x86-64 only")
            ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64 if bits == 64 else keystone.KS_MODE_32)
            encoding, count = ks.asm(source)
            return self._result(started, {"architecture": arch_name, "assembly": source, "instruction_count": count, "encoding_hex": bytes(encoding).hex(), "byte_count": len(encoding), "findings": []}, message="Approved benign assembly sample encoded; no payload generation or target execution was performed.")
        except Exception as exc:
            return self._failed(started, exc)


class RopperAnalyzer(BinaryScanner):
    name = "ropper"
    module = "ropper"
    formats = {"PE", "ELF", "Mach-O"}

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            max_bytes = min(16 * 1024 * 1024, max(4096, int(os.getenv("TREATMIND_ROPPER_MAX_BYTES", str(2 * 1024 * 1024)))))
            if self.target.file_size > max_bytes:
                raise ValueError(f"Ropper input exceeds the configured {max_bytes}-byte static search cap")
            from ropper import RopperService
            options = {"color": False, "all": False, "inst_count": 5, "type": "all", "detailed": False, "cfg_only": False, "multiprocessing": False}
            cache_dir = tempfile.TemporaryDirectory(prefix="treatmind-ropper-")
            old_cache = RopperService.CACHE_FOLDER
            RopperService.CACHE_FOLDER = cache_dir.name
            try:
                service = RopperService(options)
                service.addFile(self.target.identifier)
                service.loadGadgetsFor()
                limit = min(MAX_GADGETS, max(1, int(os.getenv("TREATMIND_MAX_GADGETS", str(MAX_GADGETS)))))
                gadgets = []
                for file_container in service.files:
                    binary = service.getFileFor(file_container.loader.fileName)
                    for gadget in getattr(binary, "gadgets", []):
                        if len(gadgets) >= limit: break
                        gadgets.append({"address": int(gadget.address), "instructions": str(gadget).splitlines()[:5]})
                    if len(gadgets) >= limit: break
            finally:
                RopperService.CACHE_FOLDER = old_cache
                cache_dir.cleanup()
            return self._result(started, {"architecture": self.target.architecture, "gadget_count": len(gadgets), "gadgets": gadgets, "limit": limit, "findings": []}, message="Bounded static gadget inventory only; no exploit chain was generated.")
        except Exception as exc:
            return self._failed(started, exc)


class PwntoolsAnalyzer(BinaryScanner):
    name = "pwntools"
    module = "pwn"
    formats = {"ELF"}

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            try:
                import pwnlib.update
                pwnlib.update.disabled = True  # it would ask pypi.org for a newer version once a week
            except ImportError:
                pass
            from pwn import ELF
            elf = ELF(self.target.identifier, checksec=False)
            symbols = list(elf.symbols.items())[:2000]
            security = elf.checksec()
            findings = []
            if isinstance(security, dict):
                for key, value in security.items():
                    if isinstance(value, bool) and not value:
                        findings.append(self._finding(f"ELF security metadata: {key}", f"pwntools reports {key} is not enabled; this is a hardening observation, not proof of vulnerability.", Severity.LOW, {"property": key, "enabled": False}, "configuration_warning"))
            return self._result(started, {"architecture": str(elf.arch), "bits": int(elf.bits), "endianness": "little" if elf.little_endian else "big", "entry_point": int(elf.entry), "symbols": [{"name": str(k), "address": int(v)} for k, v in symbols], "security_metadata": security, "findings": findings}, findings)
        except Exception as exc:
            return self._failed(started, exc)


def _angr_worker(path, queue):
    try:
        import angr
        project = angr.Project(path, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True, data_references=False, force_complete_scan=False, force_smart_scan=False)
        functions = list(project.kb.functions.values())[:1000]
        synthetic = angr.load_shellcode(b"\x90\xc3", arch=project.arch.name)
        state = synthetic.factory.blank_state(addr=synthetic.entry)
        manager = synthetic.factory.simgr(state)
        manager.step(num_inst=2)
        queue.put({"ok": True, "architecture": str(project.arch.name), "entry_point": int(project.entry), "section_count": len(project.loader.main_object.sections), "cfg_node_count": len(cfg.graph.nodes), "function_count": len(project.kb.functions), "synthetic_symbolic_steps": 2, "synthetic_symbolic_active_states": len(manager.active), "functions": [{"name": str(f.name), "address": int(f.addr), "blocks": len(getattr(f, "block_addrs_set", ()))} for f in functions]})
    except BaseException as exc:
        queue.put({"ok": False, "error": type(exc).__name__})


class AngrAnalyzer(BinaryScanner):
    name = "angr"
    module = "angr"
    formats = {"PE", "ELF", "Mach-O"}

    def run_scan(self):
        started = time.perf_counter()
        process = queue = None
        try:
            self.validate_target(self.target)
            import multiprocessing
            import psutil
            file_limit = min(self.target.max_file_size_bytes or 100 * 1024 * 1024, max(1024 * 1024, int(os.getenv("TREATMIND_ANGR_MAX_FILE_BYTES", str(16 * 1024 * 1024)))))
            if self.target.file_size > file_limit:
                raise ValueError(f"angr input is above its configured {file_limit}-byte analysis cap")
            timeout = min(60, max(1, int(os.getenv("TREATMIND_ANGR_TIMEOUT_SECONDS", "30"))))
            memory_limit = min(4096, max(128, int(os.getenv("TREATMIND_ANGR_MEMORY_LIMIT_MB", "1024"))))
            context = multiprocessing.get_context("spawn")
            queue = context.Queue(maxsize=1)
            process = context.Process(target=_angr_worker, args=(self.target.identifier, queue), daemon=True)
            process.start()
            deadline = time.monotonic() + timeout
            peak_memory = 0
            while process.is_alive() and time.monotonic() < deadline:
                process.join(0.1)
                try:
                    memory = psutil.Process(process.pid).memory_info().rss
                    peak_memory = max(peak_memory, memory)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
                if peak_memory > memory_limit * 1024 * 1024:
                    process.terminate(); process.join(2)
                    raise MemoryError("angr worker exceeded configured memory limit")
            if process.is_alive():
                process.terminate(); process.join(2)
                raise TimeoutError("angr analysis exceeded configured timeout")
            try:
                result = queue.get(timeout=2)
            except Exception as exc:
                raise RuntimeError("angr worker returned no result") from exc
            if not result.pop("ok"):
                return ToolExecution(self.name, ExecutionStatus.FAILED, f"angr worker analysis failed ({result.get('error', 'unknown error')}).", duration_seconds=round(time.perf_counter() - started, 4))
            return self._result(started, {**result, "worker_peak_memory_bytes": peak_memory, "memory_limit_mb": memory_limit, "findings": []}, message="Bounded angr CFG and synthetic symbolic analysis completed in a disposable, memory-monitored worker; the input binary was not executed on the host.")
        except Exception as exc:
            return self._failed(started, exc)
        finally:
            if process is not None and process.is_alive():
                process.terminate(); process.join(1)
            if queue is not None:
                queue.close()


class FridaAnalyzer(BinaryScanner):
    # The dependency check starts Frida's native threads, which do not survive a fork.
    isolation_start_method = "spawn"
    name = "frida"
    module = "frida"
    formats = {"PE", "ELF", "Mach-O"}

    def check_dependencies(self):
        ok, msg = super().check_dependencies()
        if not ok:
            return ok, msg
        process_name = os.getenv("TREATMIND_FRIDA_PROCESS", "").strip()
        if os.getenv("TREATMIND_FRIDA_ISOLATED") != "1" or not process_name:
            return False, "CONFIG: Dynamic inspection requires TREATMIND_FRIDA_ISOLATED=1 and an explicitly authorized TREATMIND_FRIDA_PROCESS name."
        try:
            import frida
            frida.get_local_device()
        except Exception:
            return False, "UNSUPPORTED: Frida's local runtime is unavailable in this environment."
        return True, ""

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            import frida
            expected = os.getenv("TREATMIND_FRIDA_PROCESS", "").strip().casefold()
            device = frida.get_local_device()
            matches = [p for p in device.enumerate_processes() if p.name.casefold() == expected]
            if not matches:
                return ToolExecution(self.name, ExecutionStatus.NOT_SUPPORTED, "The explicitly named authorized test process is not running; no process was attached.")
            results = [{"pid": int(p.pid), "name": p.name} for p in matches[:10]]
            return self._result(started, {"authorized_processes": results, "instrumentation_attached": False, "findings": []}, message="Explicitly named process metadata enumerated. No attach, script injection, or hooks were performed.")
        except Exception as exc:
            return self._failed(started, exc)


def _unicorn_worker(code, arch_name, bits, queue):
    # Keep native emulation crashes isolated from the long-lived CLI/test process.
    try:
        import faulthandler
        faulthandler.disable()
    except Exception:
        pass
    try:
        import unicorn
        import unicorn.x86_const as regs
        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if bits == 64 else unicorn.UC_MODE_32)
        base = 0x100000; page = (len(code) + 0xFFF) & ~0xFFF
        uc.mem_map(base, page); uc.mem_write(base, code)
        count = min(1000, max(1, int(os.getenv("TREATMIND_UNICORN_INSTRUCTION_LIMIT", "100"))))
        timeout_us = min(2_000_000, max(1000, int(os.getenv("TREATMIND_UNICORN_TIMEOUT_US", "100000"))))
        uc.emu_start(base, base + len(code), timeout=timeout_us, count=count)
        reg = regs.UC_X86_REG_RAX if bits == 64 else regs.UC_X86_REG_EAX
        queue.put({"ok": True, "registers": {"ax": int(uc.reg_read(reg))}, "instructions_limit": count, "timeout_us": timeout_us})
    except BaseException as exc:
        queue.put({"ok": False, "error": type(exc).__name__})


class UnicornAnalyzer(BinaryScanner):
    name = "unicorn"
    module = "unicorn"
    formats = {"PE", "ELF", "Mach-O", "raw"}

    def __init__(self, code=None, architecture=None):
        self.code = code if code is not None else os.getenv("TREATMIND_UNICORN_CODE_HEX")
        self.architecture = architecture

    def check_dependencies(self):
        ok, msg = super().check_dependencies()
        if ok and not self.code:
            return False, "CONFIG: Provide synthetic machine code with TREATMIND_UNICORN_CODE_HEX or the analyzer constructor."
        return ok, msg

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            import multiprocessing
            arch_name = (self.architecture or self.target.architecture or "x86_64").casefold()
            arch, bits = ARCHES[arch_name]
            if arch != "x86": raise ValueError("Unicorn adapter currently supports x86/x86-64 test snippets")
            code = bytes.fromhex(self.code) if isinstance(self.code, str) else bytes(self.code)
            if not code or len(code) > 1024: raise ValueError("synthetic emulation sample must contain 1-1024 bytes")
            context = multiprocessing.get_context("spawn")
            queue = context.Queue(maxsize=1)
            process = context.Process(target=_unicorn_worker, args=(code, arch_name, bits, queue), daemon=True)
            process.start(); process.join(5)
            if process.is_alive():
                process.terminate(); process.join(1)
                raise TimeoutError("Unicorn emulation exceeded its five-second worker bound")
            try:
                outcome = queue.get(timeout=1)
            except Exception as exc:
                raise RuntimeError("Unicorn native worker exited without a result") from exc
            queue.close()
            if not outcome.pop("ok"):
                raise RuntimeError(f"Unicorn worker failed ({outcome.get('error', 'unknown error')})")
            return self._result(started, {"architecture": arch_name, **outcome, "code_bytes": len(code), "findings": []}, message="Synthetic machine code emulated in a disposable Unicorn worker with bounded steps and memory; target file bytes were not emulated.")
        except Exception as exc:
            return self._failed(started, exc)


class ConstructAnalyzer(BinaryScanner):
    name = "construct"
    module = "construct"
    formats = {"PE", "ELF", "Mach-O", "raw"}

    def run_scan(self):
        started = time.perf_counter()
        try:
            self.validate_target(self.target)
            from construct import Bytes, Byte, Struct
            sample = self._read(16)
            if len(sample) < 16: raise ValueError("binary is shorter than the fixed 16-byte header schema")
            schema = Struct("magic" / Bytes(4), "class" / Byte, "endianness" / Byte, "version" / Byte, "os_abi" / Byte, "abi_version" / Byte, "padding" / Bytes(7))
            parsed = schema.parse(sample)
            if parsed.endianness not in (1, 2):
                raise ValueError("header endianness field is invalid")
            data = {"header": {"magic_hex": parsed.magic.hex(), "class": parsed["class"], "endianness": "little" if parsed.endianness == 1 else "big", "version": parsed.version, "os_abi": parsed.os_abi, "abi_version": parsed.abi_version}, "schema_size": 16, "file_size": self.target.file_size, "findings": []}
            if parsed.magic == b"\x7fELF" and self.target.file_format != "ELF":
                finding = self._finding("Binary format signature inconsistency", "The fixed header schema found an ELF magic value that conflicts with detected file format.", Severity.MEDIUM, {"detected_format": self.target.file_format, "magic_hex": parsed.magic.hex()}, "confirmed_validation_failure")
                data["findings"].append(finding)
                return self._result(started, data, [finding])
            return self._result(started, data)
        except Exception as exc:
            return self._failed(started, exc)


BINARY_ANALYZERS = (PEAnalyzer, LIEFAnalyzer, CapstoneAnalyzer, KeystoneAnalyzer, RopperAnalyzer,
                    PwntoolsAnalyzer, AngrAnalyzer, FridaAnalyzer, UnicornAnalyzer, ConstructAnalyzer)


def register_binary_plugins(plugin_manager):
    """Register the ten independently guarded binary analysis adapters."""
    for analyzer in BINARY_ANALYZERS:
        plugin_manager.register(analyzer)
    return plugin_manager
