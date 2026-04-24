#!/usr/bin/env python3
from __future__ import annotations

import argparse
import glob
import json
import re
import struct
from pathlib import Path
from typing import Any


LANG_ZHS = 2
TEXT_CLEAN_RE = re.compile(r'(\[.*?\])|[「」『』（）"]')


def read_uint_le(data: bytes | bytearray, offset: int, size: int) -> int:
    return int.from_bytes(data[offset : offset + size], "little", signed=False)


def read_int_le(data: bytes | bytearray, offset: int, size: int) -> int:
    return int.from_bytes(data[offset : offset + size], "little", signed=True)


def array_info(data: bytes | bytearray, offset: int) -> tuple[int, int, int]:
    tag = data[offset]
    if not 0x0D <= tag <= 0x10:
        raise ValueError(f"expected array at 0x{offset:X}, got 0x{tag:02X}")
    count_size = tag - 0x0C
    count = read_uint_le(data, offset + 1, count_size)
    width_tag = data[offset + 1 + count_size]
    width = width_tag - 0x0C
    if not 1 <= width <= 4:
        raise ValueError(f"bad array width tag 0x{width_tag:02X} at 0x{offset:X}")
    start = offset + 2 + count_size
    return count, width, start


def read_array(data: bytes | bytearray, offset: int) -> tuple[list[int], int]:
    count, width, start = array_info(data, offset)
    values = [read_uint_le(data, start + i * width, width) for i in range(count)]
    return values, start + count * width


class ScnPsb:
    def __init__(self, path: Path):
        self.path = path
        self.data = bytearray(path.read_bytes())
        if self.data[:4] != b"PSB\x00":
            raise ValueError(f"{path}: not a PSB/SCN file. Please export SCN with GARbro as no encryption.")

        (
            _sig,
            self.version,
            self.header_encrypt,
            self.header_len,
            self.names_off,
            self.strings_off,
            self.strings_data_off,
            self.chunk_offsets_off,
            self.chunk_lengths_off,
            self.chunk_data_off,
            self.entries_off,
            self.checksum,
        ) = struct.unpack("<4sHH9I", self.data[:44])

        self.section_key = self._infer_section_key()
        self.name_encrypted_start = self._find_name_encrypted_start()
        self._decrypt_payload_sections()
        self.names = self._load_names()
        self.strings = self._load_string_table(self.strings_off, self.strings_data_off)

    def _infer_section_key(self) -> int:
        return self.data[self.entries_off] ^ 0x21

    def _find_name_encrypted_start(self) -> int:
        _charset, next_off = read_array(self.data, self.names_off)
        if self.section_key and 0x0D <= (self.data[next_off] ^ self.section_key) <= 0x10:
            return next_off
        _names_data, next_off = read_array(self.data, next_off)
        if self.section_key and 0x0D <= (self.data[next_off] ^ self.section_key) <= 0x10:
            return next_off
        return self.entries_off

    def _xor_range(self, start: int, end: int, key: int | None = None) -> None:
        if key is None:
            key = self.section_key
        if key == 0 or start >= len(self.data):
            return
        end = min(end, len(self.data))
        for i in range(start, end):
            self.data[i] ^= key

    def _decrypt_payload_sections(self) -> None:
        if self.section_key == 0:
            if self.entries_off + 1 < len(self.data):
                entry_body_key = self.data[self.entries_off + 1] ^ 0x0D
                self._xor_range(self.entries_off + 1, len(self.data), entry_body_key)
            return

        ranges = [
            (self.name_encrypted_start, self.strings_off),
            (self.strings_off, self.strings_data_off),
            (self.strings_data_off, self.chunk_offsets_off),
            (self.chunk_offsets_off, self.chunk_lengths_off),
            (self.chunk_lengths_off, self.chunk_data_off),
            (self.chunk_data_off, len(self.data)),
        ]
        for start, end in ranges:
            self._xor_range(start, end)

    def _load_string_table(self, table_off: int, data_off: int) -> list[str]:
        offsets, _ = read_array(self.data, table_off)
        out: list[str] = []
        for rel in offsets:
            pos = data_off + rel
            end = pos
            while end < len(self.data) and self.data[end] != 0:
                end += 1
            out.append(bytes(self.data[pos:end]).decode("utf-8", errors="replace"))
        return out

    def _read_names_data(self, offset: int, charset_len: int) -> tuple[list[int], int]:
        count, width, start = array_info(self.data, offset)
        values: list[int] = []
        mask = int.from_bytes(bytes([self.section_key]) * width, "little") if self.section_key else 0
        for i in range(count):
            raw = read_uint_le(self.data, start + i * width, width)
            value = raw
            if mask and value >= charset_len:
                decoded = value ^ mask
                if decoded < charset_len:
                    value = decoded
            values.append(value)
        return values, start + count * width

    def _load_names(self) -> list[str]:
        charset, next_off = read_array(self.data, self.names_off)
        names_data, next_off = self._read_names_data(next_off, len(charset))
        name_indexes, _ = read_array(self.data, next_off)

        names: list[str] = []
        for index in name_indexes:
            chars: list[int] = []
            seen: set[int] = set()
            if index >= len(names_data):
                names.append(f"$name_{index}")
                continue
            chr_id = names_data[index]
            while chr_id != 0:
                if chr_id in seen:
                    break
                seen.add(chr_id)
                if chr_id >= len(names_data):
                    break
                code = names_data[chr_id]
                if code >= len(charset):
                    break
                real_chr = chr_id - charset[code]
                chars.append(real_chr & 0xFF)
                chr_id = code
            chars.reverse()
            names.append(bytes(chars).decode("utf-8", errors="replace").rstrip("\x00"))
        return names

    def parse(self, offset: int | None = None) -> Any:
        if offset is None:
            offset = self.entries_off
        if offset >= len(self.data):
            return {"$bad_offset": offset}

        tag = self.data[offset]
        if tag == 0x01:
            return None
        if tag == 0x02:
            return False
        if tag == 0x03:
            return True
        if 0x04 <= tag <= 0x08:
            return read_int_le(self.data, offset + 1, tag - 0x03)
        if 0x09 <= tag <= 0x0C:
            return read_uint_le(self.data, offset + 1, tag - 0x08)
        if 0x0D <= tag <= 0x10:
            try:
                values, _ = read_array(self.data, offset)
            except ValueError as exc:
                return {"$bad_array": str(exc), "$offset": offset}
            return values
        if 0x15 <= tag <= 0x18:
            idx = read_uint_le(self.data, offset + 1, tag - 0x14)
            return self.strings[idx] if idx < len(self.strings) else {"$string": idx}
        if tag == 0x1D:
            return 0.0
        if tag == 0x1E:
            return struct.unpack("<f", self.data[offset + 1 : offset + 5])[0]
        if tag == 0x1F:
            return struct.unpack("<d", self.data[offset + 1 : offset + 9])[0]
        if tag == 0x20:
            try:
                offsets, base = read_array(self.data, offset + 1)
            except ValueError as exc:
                return {"$bad_list": str(exc), "$offset": offset}
            return [self.parse(base + rel) for rel in offsets]
        if tag == 0x21:
            try:
                key_ids, next_off = read_array(self.data, offset + 1)
                value_offsets, base = read_array(self.data, next_off)
            except ValueError as exc:
                return {"$bad_object": str(exc), "$offset": offset}
            obj: dict[str, Any] = {}
            for key_id, rel in zip(key_ids, value_offsets):
                key = self.names[key_id] if key_id < len(self.names) else f"$key_{key_id}"
                obj[key] = self.parse(base + rel)
            return obj
        if 0x22 <= tag <= 0x25:
            idx = read_uint_le(self.data, offset + 1, tag - 0x21)
            return {"$extra": idx}
        return {"$unknown": tag, "$offset": offset}


def clean_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    value = value.replace("\\n", "\n")
    value = TEXT_CLEAN_RE.sub("", value)
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return " ".join(part.strip() for part in value.splitlines() if part.strip())


def pick_lang_text(text_entry: list[Any], lang: int) -> tuple[str, str]:
    lines = text_entry[2] if len(text_entry) > 2 and isinstance(text_entry[2], list) else []
    if lang >= len(lines) or not isinstance(lines[lang], list):
        return "", ""

    lang_line = lines[lang]
    character = clean_text(lang_line[0]) if len(lang_line) > 0 else ""
    sentence = clean_text(lang_line[1]) if len(lang_line) > 1 else ""

    if not character and len(text_entry) > 0:
        character = clean_text(text_entry[0])
    if character in {"??", "？？"}:
        character = ""

    return character, sentence


def scene_title(scene: dict[str, Any], lang: int) -> str:
    title = scene.get("title")
    if isinstance(title, list) and lang < len(title):
        return clean_text(title[lang])
    if isinstance(title, str):
        return clean_text(title)
    return ""


def load_data(path: Path) -> dict[str, Any]:
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    if path.suffix.lower() == ".scn":
        return ScnPsb(path).parse()
    raise ValueError(f"unsupported input file: {path}")


def extract_lines(data: dict[str, Any], lang: int, narrator: str) -> list[str]:
    scenes = data.get("scenes")
    if not isinstance(scenes, list):
        return []

    output: list[str] = []
    for scene in scenes:
        if not isinstance(scene, dict):
            continue

        texts = scene.get("texts")
        if not isinstance(texts, list):
            continue

        scene_lines: list[str] = []
        for text_entry in texts:
            if not isinstance(text_entry, list):
                continue
            character, sentence = pick_lang_text(text_entry, lang)
            if not sentence:
                continue
            scene_lines.append(f"{character or narrator}：{sentence}")

        if not scene_lines:
            continue

        title = scene_title(scene, lang)
        if title:
            if output and output[-1] != "":
                output.append("")
            output.append(f"【{title}】")
        output.extend(scene_lines)

    return output


def iter_input_files(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path]

    json_files = sorted(input_path.glob("*.json"))
    if json_files:
        return json_files

    scn_files = sorted(input_path.glob("*.scn"))
    if scn_files:
        return scn_files

    pattern_files = sorted(Path(p) for p in glob.glob(str(input_path)))
    return pattern_files


def write_outputs(files: list[Path], output_dir: Path, lang: int, narrator: str, single_file: bool) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    if single_file:
        merged: list[str] = []
        for path in files:
            data = load_data(path)
            lines = extract_lines(data, lang, narrator)
            if merged:
                merged.append("")
            merged.append(f"===== {path.stem} =====")
            merged.extend(lines)
        (output_dir / "all_zh_text.txt").write_text("\n".join(merged) + "\n", encoding="utf-8")
        return

    for path in files:
        data = load_data(path)
        lines = extract_lines(data, lang, narrator)
        out = output_dir / f"{path.stem}.txt"
        if lines:
            out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            out.write_text("", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="ATRI SCN dialogue exporter. Input can be SCN files exported by GARbro with no encryption, or parsed JSON."
    )
    parser.add_argument("-i", "--input", type=Path, required=True, help="input SCN/JSON directory or single file")
    parser.add_argument("-o", "--output", type=Path, default=Path("output"), help="output directory")
    parser.add_argument("-l", "--language", type=int, default=LANG_ZHS, help="0=JP 1=EN 2=ZHS 3=ZHT")
    parser.add_argument("--narrator", default="旁白", help="fallback speaker name for narration")
    parser.add_argument("--single-file", action="store_true", help="merge all results into all_zh_text.txt")
    args = parser.parse_args()

    files = iter_input_files(args.input)
    if not files:
        raise SystemExit("No input files found.")

    write_outputs(files, args.output, args.language, args.narrator, args.single_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
