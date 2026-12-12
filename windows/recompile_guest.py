"""Recompile a locally supplied Saros ELF and its 40 guest modules for Windows."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess
import tempfile

CLEAN_ELF = "7340d93dc9e90a3590c00c49c73b2f26373696b29afa214aeb6fffd80e7afc24"
NATIVE_ELF = "2bf0b49a214223c949c37c9743c6a75003c079b4701b1b7c21a4928b9cea0d6c"
REPORTED_ELF = "36f8db0dc070701b46d8b7a72af97f94c08005de7991442bdde52afacf581049"
LOW_ELF = "a8b980effdef4d2c223fd5f0aa3de8b5a6da1f936e4a94d74ad15b00dde20306"
LOW_EXE = "87b865670071270b131b9521eb1424f2519f7f64cdf411dd816d7e265a6652a3"
REFERENCE_SEGMENTS = "f1c6737687d32e342c35cbdb6162afeec3ae6893845f9435fb241938dfafa006"


FRAMED_EXE = "6a87f5e2031b16683217cf7eb8d1fc3a659385f884de096373f29b02a393cffa"
FRAMED_LOW_EXE = "b9de51eb68ef5909e15c1e9a1a37b9128299bcac22adef2787b72c16037487ac"
DISPLAY_PREFIXES = (
    bytes.fromhex("41c707"),
    bytes.fromhex("41c706"),
    bytes.fromhex("41c70424"),
    bytes.fromhex("41c74500"),
    bytes.fromhex("c703"),
    bytes.fromhex("c74500"),
)
REFERENCE_PE_SIZE_WORDS = (0x20BEEE9, 0x20BEF0A)
TLS_SELF_LOAD = bytes.fromhex("64488b042500000000")
TLS_THREAD_POINTER_LOAD = bytes.fromhex("65488b042558000000488b04c8488d80")
TLS_SELF_LOAD_STUB_SIZE = 46


def guest_manifest(low=False, updated_framing=False):
    expected = json.loads(Path(__file__).with_name("guest-files.json").read_text(encoding="utf-8"))
    if updated_framing:
        expected["Saros.exe"] = FRAMED_LOW_EXE if low else FRAMED_EXE
    elif low:
        expected["Saros.exe"] = LOW_EXE
    return expected


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def program_segments(image, *, allow_variant=False):
    if len(image) < 64 or image[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Expected a little-endian ELF64 title")
    table = struct.unpack_from("<Q", image, 32)[0]
    stride, count = struct.unpack_from("<HH", image, 54)
    valid_count = count >= 2 if allow_variant else count == 14
    if stride != 56 or not valid_count or table + stride * count > len(image):
        raise ValueError("Unexpected Saros ELF program header table")
    segments = list(struct.iter_unpack("<IIQQQQQQ", image[table:table + stride * count]))
    if any(size > 0 and offset + size > len(image) for _, _, offset, _, _, size, _, _ in segments):
        raise ValueError("A Saros ELF segment extends past the end of the file")
    return segments


def segment_hash(image, segments):
    # Hash ELF identity, entry point, flags, program headers and their payloads.
    # Reconstruction may relocate segments or change unused file padding.
    h = hashlib.sha256(image[:32])
    h.update(image[48:52])
    view = memoryview(image)
    for kind, flags, offset, va, pa, size, memory, align in segments:
        h.update(struct.pack("<IIQQQQQ", kind, flags, va, pa, size, memory, align))
        h.update(view[offset:offset + size])
    return h.hexdigest()


def find_display_initializers(image, segments):
    """Locate a unique width/height immediate initializer pair inside executable PT_LOAD segments."""
    exec_ranges = [(offset, offset + size) for kind, flags, offset, _, _, size, _, _ in segments
                   if kind == 1 and (flags & 1) and size > 0]
    if not exec_ranges:
        exec_ranges = [(offset, offset + size) for kind, _, offset, _, _, size, _, _ in segments
                       if kind == 1 and size > 0]
    for before in ((3840, 2160), (2560, 1440)):
        w_bytes, h_bytes = struct.pack("<I", before[0]), struct.pack("<I", before[1])
        for prefix in DISPLAY_PREFIXES:
            pw, ph = prefix + w_bytes, prefix + h_bytes
            hits = []
            for start, end in exec_ranges:
                pos = start
                while True:
                    i = image.find(pw, pos, end)
                    if i == -1:
                        break
                    j = image.find(ph, i + len(pw), min(end, i + len(pw) + 128))
                    if j != -1:
                        hits.append((i + len(prefix), j + len(prefix), prefix, before))
                    pos = i + 1
            if len(hits) == 1:
                return hits[0]
    return None


def find_pe_size_words(path, expected_size):
    """Find the unique width/height immediate offsets in a relinked Saros.exe."""
    data = Path(path).read_bytes()
    w, h = expected_size
    w_bytes, h_bytes = struct.pack("<I", w), struct.pack("<I", h)
    ref_prefix = DISPLAY_PREFIXES[0]
    if len(data) >= REFERENCE_PE_SIZE_WORDS[-1] + 4:
        o0, o1 = REFERENCE_PE_SIZE_WORDS
        if (data[o0 - 3:o0 + 4] == ref_prefix + w_bytes and
                data[o1 - 3:o1 + 4] == ref_prefix + h_bytes):
            return {"offsets": [o0, o1], "prefix": ref_prefix.hex(), "base_size": [w, h]}
    for prefix in DISPLAY_PREFIXES:
        pw, ph = prefix + w_bytes, prefix + h_bytes
        hits = []
        pos = 0
        while True:
            i = data.find(pw, pos)
            if i == -1:
                break
            j = data.find(ph, i + len(pw), min(len(data), i + len(pw) + 128))
            if j != -1:
                hits.append((i + len(prefix), j + len(prefix)))
            pos = i + 1
        if len(hits) == 1:
            return {"offsets": [hits[0][0], hits[0][1]], "prefix": prefix.hex(), "base_size": [w, h]}
    return None


def validate_pe64(path, *, is_exe=False):
    """Check that a relinker output is a structurally valid x86-64 PE image."""
    with Path(path).open("rb") as stream:
        head = stream.read(0x1000)
    if len(head) < 0x100 or head[:2] != b"MZ":
        return False
    pe_offset = struct.unpack_from("<I", head, 0x3C)[0]
    if pe_offset + 24 > len(head):
        with Path(path).open("rb") as stream:
            stream.seek(pe_offset)
            pe_header = stream.read(24)
    else:
        pe_header = head[pe_offset:pe_offset + 24]
    if len(pe_header) < 24 or pe_header[:4] != b"PE\x00\x00":
        return False
    machine = struct.unpack_from("<H", pe_header, 4)[0]
    characteristics = struct.unpack_from("<H", pe_header, 22)[0]
    if machine != 0x8664:
        return False
    if is_exe and (characteristics & 0x2000):
        return False
    return True


def patch_unreachable_tls_self_loads(path):
    """Route redundant-prefix FS:[0] loads missed by relinker reachability through its TLS block."""
    path = Path(path)
    with path.open("r+b") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE) as image:
        if len(image) < 0x40 or image[:2] != b"MZ":
            raise ValueError(f"Expected a PE image at {path}")
        pe_offset = struct.unpack_from("<I", image, 0x3C)[0]
        if pe_offset + 24 > len(image) or image[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise ValueError(f"Invalid PE header at {path}")
        if image.find(TLS_SELF_LOAD) < 0:
            return 0
        section_count = struct.unpack_from("<H", image, pe_offset + 6)[0]
        optional_size = struct.unpack_from("<H", image, pe_offset + 20)[0]
        optional = pe_offset + 24
        if optional + optional_size > len(image) or optional_size < 64:
            raise ValueError(f"Invalid PE optional header at {path}")
        if struct.unpack_from("<H", image, optional)[0] != 0x20B:
            raise ValueError(f"Expected a PE32+ image at {path}")
        image_base = struct.unpack_from("<Q", image, optional + 24)[0]
        section_table = optional + optional_size
        if section_table + section_count * 40 > len(image):
            raise ValueError(f"Invalid PE section table at {path}")

        sections = []
        for index in range(section_count):
            header = section_table + index * 40
            name = image[header:header + 8].split(b"\0", 1)[0].decode("ascii", "replace")
            virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", image, header + 8)
            characteristics = struct.unpack_from("<I", image, header + 36)[0]
            if raw_size and (raw_offset > len(image) or raw_size > len(image) - raw_offset):
                raise ValueError(f"PE section {name} extends past the image")
            sections.append({
                "name": name,
                "header": header,
                "virtual_size": virtual_size,
                "rva": rva,
                "raw_size": raw_size,
                "raw_offset": raw_offset,
                "characteristics": characteristics,
            })

        executable = [
            section for section in sections
            if section["name"].startswith(".elf") and section["characteristics"] & 0x20000000
        ]
        matches = []
        for section in executable:
            start = section["raw_offset"]
            end = start + section["raw_size"]
            search = start
            while True:
                fs_offset = image.find(TLS_SELF_LOAD, search, end)
                if fs_offset < 0:
                    break
                prefix_start = fs_offset
                while prefix_start > start and image[prefix_start - 1] == 0x66:
                    prefix_start -= 1
                prefix_count = fs_offset - prefix_start
                instruction_length = prefix_count + len(TLS_SELF_LOAD)
                if 1 <= prefix_count <= 6 and prefix_start + instruction_length <= end:
                    rva = section["rva"] + prefix_start - start
                    matches.append((prefix_start, rva, instruction_length))
                search = fs_offset + 1

        if not matches:
            return 0

        tls_section = next((section for section in sections if section["name"] == ".gtls"), None)
        code_section = next((section for section in sections if section["name"] == ".gtcode"), None)
        if tls_section is None or code_section is None:
            raise ValueError("Unrewritten FS:[0] loads found without the relinker's .gtls/.gtcode sections")
        if not code_section["characteristics"] & 0x20000000:
            raise ValueError("The relinker's .gtcode section is not executable")
        if tls_section["raw_size"] < 24:
            raise ValueError("The relinker's .gtls section is too small")

        index_va = struct.unpack_from("<Q", image, tls_section["raw_offset"] + 16)[0]
        if index_va < image_base or index_va - image_base > 0xFFFFFFFF:
            raise ValueError("The relinker's TLS index address is outside the PE image")
        index_rva = index_va - image_base
        if not tls_section["rva"] <= index_rva or index_rva + 4 > tls_section["rva"] + tls_section["virtual_size"]:
            raise ValueError("The relinker's TLS index is outside the .gtls section")

        code_start = code_section["raw_offset"]
        code_end = code_start + code_section["raw_size"]
        pointer_offsets = set()
        search = code_start
        while True:
            offset = image.find(TLS_THREAD_POINTER_LOAD, search, code_end)
            if offset < 0:
                break
            immediate = offset + len(TLS_THREAD_POINTER_LOAD)
            if immediate + 4 <= code_end:
                pointer_offsets.add(struct.unpack_from("<I", image, immediate)[0])
            search = offset + 1
        if len(pointer_offsets) != 1:
            raise ValueError("Cannot determine a unique guest TLS thread-pointer offset in .gtcode")
        thread_pointer_offset = pointer_offsets.pop()

        code_rva = code_section["rva"] + code_section["virtual_size"]
        code_offset = code_section["raw_offset"] + code_section["virtual_size"]
        required = len(matches) * TLS_SELF_LOAD_STUB_SIZE
        if (code_section["virtual_size"] > code_section["raw_size"] or
                required > code_section["raw_size"] - code_section["virtual_size"]):
            raise ValueError("The relinker's .gtcode section has no room for TLS fallback stubs")
        next_sections = [section["rva"] for section in sections if section["rva"] > code_section["rva"]]
        if next_sections and code_rva + required > min(next_sections):
            raise ValueError("TLS fallback stubs would overlap the next PE section")

        for index, (site_offset, site_rva, instruction_length) in enumerate(matches):
            stub_rva = code_rva + index * TLS_SELF_LOAD_STUB_SIZE
            stub = bytearray.fromhex("488d642480518b0d")
            stub.extend(struct.pack("<i", index_rva - (stub_rva + len(stub) + 4)))
            stub.extend(TLS_THREAD_POINTER_LOAD)
            stub.extend(struct.pack("<I", thread_pointer_offset))
            stub.extend(bytes.fromhex("59488da42480000000e9"))
            stub.extend(struct.pack("<i", site_rva + instruction_length - (stub_rva + len(stub) + 4)))
            if len(stub) != TLS_SELF_LOAD_STUB_SIZE:
                raise ValueError("Unexpected TLS fallback stub size")

            branch = stub_rva - (site_rva + 5)
            if not -(1 << 31) <= branch < (1 << 31):
                raise ValueError("TLS fallback stub is outside the guest instruction's rel32 range")
            image[site_offset:site_offset + instruction_length] = (
                b"\xE9" + struct.pack("<i", branch) + b"\x90" * (instruction_length - 5)
            )
            stub_offset = code_offset + index * TLS_SELF_LOAD_STUB_SIZE
            image[stub_offset:stub_offset + TLS_SELF_LOAD_STUB_SIZE] = stub

        struct.pack_into("<I", image, code_section["header"] + 8, code_section["virtual_size"] + required)
        image.flush()
        return len(matches)


def native_title(elf, output, low=False, *, allow_variant=False):
    image = bytearray(elf.read_bytes())
    original = hashlib.sha256(image).hexdigest()
    segments = program_segments(image, allow_variant=allow_variant)
    reference = original in (CLEAN_ELF, NATIVE_ELF)
    known = reference or original == REPORTED_ELF or (len(segments) == 14 and segment_hash(image, segments) == REFERENCE_SEGMENTS)
    if not known and not allow_variant:
        raise ValueError(f"Unrecognized Saros ELF SHA-256 {original}")
    after = (1280, 720) if low else (2560, 1440)
    if known:
        if original != NATIVE_ELF or low:
            before = (2560, 1440) if original == NATIVE_ELF else (3840, 2160)
            for va, old, new in zip((0x20AEEE6, 0x20AEF07), before, after):
                matches = [s for s in segments if s[0] == 1 and s[3] <= va and va + 7 <= s[3] + s[5]]
                if len(matches) != 1:
                    raise ValueError(f"Invalid segment for display initializer at {va:#x}")
                offset = matches[0][2] + va - matches[0][3]
                if image[offset:offset + 7] != bytes.fromhex("41c707") + struct.pack("<I", old):
                    raise ValueError(f"Unexpected display initializer at {va:#x}")
                struct.pack_into("<I", image, offset + 3, new)
        # Reconstruction can differ in bytes the relinker doesn't use. For the
        # reported dump, equivalence is established by the final 41 output hashes.
        if reference and hashlib.sha256(image).hexdigest() != (LOW_ELF if low else NATIVE_ELF):
            raise ValueError("The patched title does not match the reference input")
    else:
        hit = find_display_initializers(image, segments)
        if hit is not None:
            w_off, h_off, _prefix, _before = hit
            struct.pack_into("<I", image, w_off, after[0])
            struct.pack_into("<I", image, h_off, after[1])
        else:
            print(f"[recompile_guest] Variant ELF {original[:12]}: display initializer not matched; "
                  "using profile and command-line resolution.", flush=True)
    output.write_bytes(image)
    return known


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relinker", type=Path, required=True, help="Path to the Windows AnyPS5 relinker.exe")
    parser.add_argument("--elf", type=Path, required=True, help="Decoded ELF for PPSA07631")
    parser.add_argument("--updated-framing", action="store_true", help="Verify output of the late-frame-pointer relinker")
    parser.add_argument("--720p", dest="low", action="store_true", help="Build the 1280 by 720 title")
    parser.add_argument("--allow-variant", action="store_true",
                        help="Accept variant 01.000.000 or 01.005.002 ELFs and validate PE64 relinker outputs")
    parser.add_argument("--manifest-out", type=Path, help="Optional JSON path to record generated output hashes and offsets")
    parser.add_argument("--modules", type=Path, required=True, help="Directory containing decoded prx/ and sce_module/")
    parser.add_argument("--output", type=Path, required=True, help="New directory for the verified Windows guest images")
    args = parser.parse_args()
    dest = args.output.resolve()
    if dest.exists() or not dest.parent.is_dir():
        parser.error("--output must name a new directory beneath an existing parent")
    modules = args.modules.resolve(strict=True)
    for name in ("prx", "sce_module"):
        if not (modules / name).is_dir():
            parser.error(f"Missing module directory {modules / name}")
    expected = guest_manifest(args.low, args.updated_framing)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix="saros-build-") as temporary:
        work = Path(temporary)
        title = work / "Saros.elf"
        native_title(args.elf, title, args.low, allow_variant=args.allow_variant)
        images = work / "images"
        images.mkdir()
        subprocess.run([str(args.relinker.resolve(strict=True)), "--windows", "--to-intel", "--frame-red-zone",
                        "--sce-module-path", str(modules), str(title), str(images / "Saros.exe")],
                       cwd=work, check=True)
        unpatched_actual = {p.relative_to(images).as_posix(): file_hash(p) for p in images.rglob("*") if p.is_file()}
        unpatched_reference = unpatched_actual == expected
        exe = images / "Saros.exe"
        if not exe.is_file() or not validate_pe64(exe, is_exe=True):
            if not unpatched_reference and not args.allow_variant:
                changes = [f"{path}: got {unpatched_actual.get(path, 'missing')}, expected {expected.get(path, 'absent')}"
                           for path in sorted(unpatched_actual.keys() | expected.keys())
                           if unpatched_actual.get(path) != expected.get(path)]
                raise ValueError("The relinker produced different Windows images. Input ELF SHA-256 "
                                 + file_hash(args.elf) + "\n" + "\n".join(changes))
            raise ValueError("The relinker did not produce a valid x86-64 Saros.exe")
        patched_tls = patch_unreachable_tls_self_loads(exe)
        if patched_tls:
            print(f"Patched {patched_tls} unreachable guest FS TLS self-load(s)", flush=True)
        actual = {p.relative_to(images).as_posix(): file_hash(p) for p in images.rglob("*") if p.is_file()}
        is_reference = unpatched_reference and not patched_tls
        if not unpatched_reference:
            if not args.allow_variant:
                changes = [f"{path}: got {unpatched_actual.get(path, 'missing')}, expected {expected.get(path, 'absent')}"
                           for path in sorted(unpatched_actual.keys() | expected.keys())
                           if unpatched_actual.get(path) != expected.get(path)]
                raise ValueError("The relinker produced different Windows images. Input ELF SHA-256 "
                                 + file_hash(args.elf) + "\n" + "\n".join(changes))
        if not is_reference:
            if "Saros.exe" not in actual or not validate_pe64(images / "Saros.exe", is_exe=True):
                raise ValueError("The relinker did not produce a valid x86-64 Saros.exe")
            bad = [rel for rel in sorted(actual) if rel != "Saros.exe" and not validate_pe64(images / rel)]
            if bad:
                raise ValueError("The relinker produced invalid PE64 guest module(s): " + ", ".join(bad))
        if args.manifest_out:
            base_size = (1280, 720) if args.low else (2560, 1440)
            size_words = find_pe_size_words(images / "Saros.exe", base_size)
            args.manifest_out.write_text(json.dumps({
                "is_reference": is_reference,
                "elf_sha256": file_hash(args.elf),
                "files": actual,
                "size_words": size_words,
            }, indent=2) + "\n", encoding="utf-8")
        images.rename(dest)
    label = "Verified" if is_reference else "Built variant"
    print(f"{label} {len(actual)} Windows images in {dest}")


if __name__ == "__main__":
    main()
