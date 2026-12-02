import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime
from itertools import zip_longest
from pathlib import Path

from rich import box
from rich.console import Console
from rich.table import Table

# TODO: manually call our parser once it is completed.


# TODO: change these values off of my actual directories for final commit

ORIGINAL_IMAGE = r"C:\Users\hogeb\Downloads\IMG_4508.JPG"
OUR_CLEANED_IMAGE = r"C:\Users\hogeb\Downloads\cleaned_pic.JPG"

# Leave blank to enter the MAT2 output path when prompted.
MAT2_IMAGE = r"C:\Users\hogeb\Downloads\mat2_image.jpg"

# ExifTool must be available on PATH.
EXIFTOOL_COMMAND = "exiftool"

# ---------- Face / person detection ----------
# These are matched against the tag NAME (last part of the key) or the GROUP
# part, not against values. Patterns are written to avoid hits such as
# "Interface", "Surface" or "PersonalFunctions". Review hits manually: a
# keyword match is a hint, not proof of facial data.
FACE_NAME_PATTERNS = [
    re.compile(r"(?<![A-Za-z])[Ff]ace|(?<=[a-z])Face"),
    re.compile(r"^region", re.IGNORECASE),
    re.compile(r"displayname|emaildigest|facial|biometric", re.IGNORECASE),
    re.compile(r"[Pp]erson(?!al)|[Pp]eople"),
]
FACE_GROUP_PATTERNS = [
    re.compile(r"mwg-rs", re.IGNORECASE),
]

# Focused ExifTool queries run against every image.
EXIFTOOL_QUERIES = {
    "gps": ["-gps:all"],
    "camera": [
        "-Make", "-Model", "-LensModel", "-LensInfo",
        "-SerialNumber", "-BodySerialNumber", "-LensSerialNumber",
    ],
    "thumbnails": [
        "-ThumbnailImage", "-PreviewImage",
        "-MPImage*", "-OtherImage", "-JpgFromRaw",
    ],
    "additional": ["-IPTC:all", "-Photoshop:all", "-Comment"],
    "author": [
        "-Artist", "-Author", "-Creator", "-Copyright", "-By-line",
        "-Credit", "-OwnerName", "-CameraOwnerName", "-Rights", "-XPAuthor",
    ],
    "timestamps": [
        "-DateTimeOriginal", "-CreateDate", "-ModifyDate",
        "-OffsetTime*", "-SubSecTime*",
    ],
    "software": [
        "-Software", "-CreatorTool", "-ProcessingSoftware",
        "-HistoryAgent", "-HistorySoftwareAgent",
    ],
    "unique_ids": [
        "-ImageUniqueID", "-DocumentID", "-InstanceID", "-OriginalDocumentID",
    ],
    "xmp_makernotes": ["-XMP:all", "-MakerNotes:all"],
    "icc": ["-ICC_Profile:all"],
}

VERIFICATION_CATEGORIES = {
    "GPS metadata": "gps",
    "Camera/lens metadata": "camera",
    "Thumbnail/preview/embedded images": "thumbnails",
    "IPTC/Photoshop/comment metadata": "additional",
    "Facial identification metadata": "faces",
    "Author metadata": "author",
    "Timestamps": "timestamps",
    "Software/edit history": "software",
    "Unique IDs": "unique_ids",
    "XMP/MakerNotes": "xmp_makernotes",
    "ICC color profile": "icc",
}

# Fields that describe the file itself rather than embedded metadata. They
# always differ between files (name, size, dates, ExifTool version) or are
# structural (dimensions, encoding), so they are left out of the comparisons.
IGNORED_GROUPS = {"file", "system", "exiftool"}
IGNORED_TAGS = {"sourcefile", "imagesize", "megapixels"}
# JFIF is a harmless header, so it is also ignored in the "remaining" table.
# The raw segment inventory still lists it.
REMAINING_IGNORED_GROUPS = IGNORED_GROUPS | {"jfif"}

MARKER_NAMES = {0xDB: "DQT", 0xC4: "DHT", 0xDA: "SOS", 0xDD: "DRI", 0xCC: "DAC"}

# Notes shown next to each leftover APPn/COM segment (matched by prefix).
SEGMENT_NOTES = [
    ("JFIF", "JFIF header (harmless)"),
    ("Exif", "EXIF block (camera, GPS, timestamps)"),
    ("http://ns.adobe.com/x", "XMP block"),
    ("ICC_PROFILE", "ICC color profile (affects colors)"),
    ("Adobe", "Adobe APP14 color transform (affects decoding)"),
    ("MPF", "Multi-picture data (may embed extra images)"),
    ("Photoshop", "Photoshop/IPTC block"),
]

# Segments that change how the image renders if they are removed.
RENDERING_SEGMENTS = [
    ("ICC_PROFILE", "ICC color profile", "colors may render differently"),
    ("Adobe", "Adobe APP14 color transform", "some decoders may misread colors"),
]

# Table width used when the report is written to a file.
REPORT_WIDTH = 160

console = Console(markup=False)

_seen_warnings = set()


# ---------- General helpers ----------

def format_value(value):
    """Convert a value into a readable string."""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)

    return str(value)


def print_table(headers, rows):
    """Print a formatted table using Rich."""
    table = Table(
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
        show_lines=False,
        expand=True,
    )

    for header in headers:
        table.add_column(str(header), overflow="fold", no_wrap=False)

    for row in rows:
        table.add_row(*[format_value(value) for value in row])

    console.print(table)


def run_exiftool(arguments):
    """Run ExifTool with the supplied arguments and return stdout."""
    result = subprocess.run(
        [EXIFTOOL_COMMAND] + arguments,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr or f"ExifTool failed: {arguments}")

    # Surface warnings (for example corrupt metadata), once each.
    name = os.path.basename(arguments[-1])

    for line in result.stderr.splitlines():
        line = line.strip()

        if line and (name, line) not in _seen_warnings:
            _seen_warnings.add((name, line))
            print(f"EXIFTOOL WARNING ({name}): {line}")

    return result.stdout


def validate_jpeg(path):
    """Confirm that a file exists and begins with a JPEG signature."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as file:
        if file.read(3) != b"\xFF\xD8\xFF":
            raise ValueError(f"Invalid JPEG file: {path}")


# ---------- Metadata inspection ----------

def is_structural(key, ignored_groups=IGNORED_GROUPS):
    """True for file-level or structural fields that are not embedded metadata."""
    parts = key.split(":")
    group = parts[0].lower() if len(parts) > 1 else ""

    return group in ignored_groups or parts[-1].lower() in IGNORED_TAGS


def load_metadata(path):
    """Load recognized and unknown metadata using ExifTool."""
    output = run_exiftool([
        "-json", "-a", "-U", "-G0:1:2:3:4", "-s", "-struct", "-ee3",
        "-api", "RequestAll=3", path,
    ])

    records = json.loads(output)
    metadata = records[0] if records else {}

    return {
        key: value
        for key, value in metadata.items()
        if not is_structural(key)
    }


def is_face_field(key):
    """Return True if a metadata key looks like facial/person data."""
    parts = key.split(":")
    name = parts[-1]
    groups = ":".join(parts[:-1])

    return (
        any(pattern.search(name) for pattern in FACE_NAME_PATTERNS)
        or any(pattern.search(groups) for pattern in FACE_GROUP_PATTERNS)
    )


def find_face_fields(metadata):
    """Return metadata fields whose names look like facial/person data."""
    return {key: value for key, value in metadata.items() if is_face_field(key)}


def inspect_metadata(metadata, path):
    """Run the focused ExifTool queries and keyword searches for one image."""
    inspection = {
        name: run_exiftool(arguments + ["-a", "-G1", "-s", path]).strip()
        for name, arguments in EXIFTOOL_QUERIES.items()
    }

    inspection["faces"] = find_face_fields(metadata)

    return inspection


# ---------- JPEG image data fingerprint ----------

def sha256(data):
    """Return the SHA-256 hex digest of the supplied bytes."""
    return hashlib.sha256(data).hexdigest()


def marker_label(marker):
    """Return a readable name for a JPEG marker byte."""
    if marker in MARKER_NAMES:
        return MARKER_NAMES[marker]

    if 0xC0 <= marker <= 0xCF:
        return f"SOF{marker - 0xC0}"

    return f"0x{marker:02X}"


def find_scan_end(data, pos):
    """Return the offset where entropy-coded scan data ends."""
    while True:
        index = data.find(b"\xFF", pos)

        if index == -1 or index + 1 >= len(data):
            return len(data)

        next_byte = data[index + 1]

        if next_byte == 0x00 or 0xD0 <= next_byte <= 0xD7:
            pos = index + 2
        elif next_byte == 0xFF:
            pos = index + 1
        else:
            return index


def describe_segment(marker, payload):
    """Summarize an APPn/COM segment without relying on ExifTool."""
    name = "COM" if marker == 0xFE else f"APP{marker - 0xE0}"
    ident = payload[:40].split(b"\x00")[0].decode("latin-1")
    ident = "".join(char if char.isprintable() else "?" for char in ident)

    return {"name": name, "bytes": len(payload), "ident": ident}


def get_jpeg_fingerprint(path):
    """
    Hash every part of the JPEG that makes up the image itself:
    quantization tables, Huffman tables, frame header, scan header,
    and the entropy-coded compressed data. APPn and COM segments
    (EXIF, XMP, ICC, JFIF, IPTC, comments, MPF) are not hashed because
    they are metadata, not image data. They are inventoried instead, so
    leftovers can be reported independently of ExifTool.

    Anything after the final EOI marker is counted separately.
    """
    with open(path, "rb") as file:
        data = file.read()

    if data[:2] != b"\xFF\xD8":
        raise ValueError(f"Not a JPEG: {path}")

    parts = []
    segments = []
    pos = 2
    found_eoi = False

    while pos < len(data):
        if data[pos] != 0xFF:
            raise ValueError(f"Expected marker at offset {pos} in {path}")

        start = pos

        while pos < len(data) and data[pos] == 0xFF:
            pos += 1

        if pos >= len(data):
            raise ValueError("Unexpected end of file inside marker")

        marker = data[pos]
        pos += 1

        if marker == 0xD9:
            found_eoi = True
            break

        if marker == 0x00:
            raise ValueError(f"Unexpected stuffed byte at offset {start}")

        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue

        if pos + 2 > len(data):
            raise ValueError("Truncated segment length")

        length = int.from_bytes(data[pos:pos + 2], "big")

        if length < 2 or pos + length > len(data):
            raise ValueError(f"Bad segment length at offset {start}")

        end = pos + length

        if 0xE0 <= marker <= 0xEF or marker == 0xFE:
            segments.append(describe_segment(marker, data[pos + 2:end]))
        else:
            parts.append((marker_label(marker), sha256(data[start:end])))

        pos = end

        if marker == 0xDA:
            scan_end = find_scan_end(data, pos)
            parts.append(("SCAN", sha256(data[pos:scan_end])))
            pos = scan_end

    if not found_eoi:
        raise ValueError(f"JPEG EOI marker not found: {path}")

    return {
        "parts": parts,
        "segments": segments,
        "trailing_bytes": len(data) - pos,
    }


def verify_image_data(original_fp, cleaned_fp):
    """Compare two fingerprints and report what, if anything, differs."""
    first_difference = next(
        (
            f"#{index}: {a[0] if a else 'missing'} vs {b[0] if b else 'missing'}"
            for index, (a, b) in enumerate(
                zip_longest(original_fp["parts"], cleaned_fp["parts"])
            )
            if a != b
        ),
        None,
    )

    return {
        "image_data_identical": first_difference is None,
        "first_difference": first_difference,
    }


# ---------- Cleaning and input ----------

def clean_with_exiftool(original_path, output_path):
    """Create a cleaned copy using ExifTool."""
    print("\n========== EXIFTOOL METADATA REMOVAL ==========")

    if os.path.exists(output_path):
        os.remove(output_path)

    run_exiftool(["-all=", "-o", output_path, original_path])

    validate_jpeg(output_path)

    print(f"ExifTool cleaned image created: {output_path}")


def get_images():
    """Collect cleaned images produced by other programs."""
    images = []

    for label, path in [("MAT2", MAT2_IMAGE)]:
        if not path:
            print(f"\n========== {label} INPUT ==========")

            # Prompt on the real terminal even when the report goes to a file.
            print(
                f"Enter the path of {label}'s cleaned JPEG "
                "(or press Enter to skip): ",
                end="",
                file=sys.__stdout__,
                flush=True,
            )
            path = input().strip().strip('"')

        if not path:
            print(f"No {label} image supplied; skipping.")
            continue

        validate_jpeg(path)
        images.append({"label": label, "path": path})

    return images


def load_record(path):
    """Gather everything needed to analyze one image."""
    metadata = load_metadata(path)

    return {
        "path": path,
        "metadata": metadata,
        "inspection": inspect_metadata(metadata, path),
        "fingerprint": get_jpeg_fingerprint(path),
    }


# ---------- Reports ----------

def get_status(key, original, cleaned):
    """Classify how one metadata field changed."""
    if key not in original and key not in cleaned:
        return "ABSENT"

    if key not in cleaned:
        return "REMOVED"

    if key not in original:
        return "ADDED"

    return "UNCHANGED" if original[key] == cleaned[key] else "CHANGED"


def compare_all_images(image_records):
    """Compare every metadata field of each cleaned image to the original."""
    original = image_records["ORIGINAL"]["metadata"]
    summary_rows = []

    for label, record in image_records.items():
        if label == "ORIGINAL":
            continue

        cleaned = record["metadata"]
        counts = Counter()
        rows = []

        for key in sorted(set(original) | set(cleaned)):
            status = get_status(key, original, cleaned)
            counts[status] += 1

            # Only differences appear in the individual comparison table.
            # Fields that survived unchanged are listed separately in
            # print_remaining_metadata.
            if status != "UNCHANGED":
                rows.append([
                    key,
                    original.get(key, "<not present>"),
                    cleaned.get(key, "<not present>"),
                    status,
                ])

        print(f"\n========== ORIGINAL vs {label} ==========")
        print("\nMETADATA COMPARISON")

        if rows:
            print_table(
                ["METADATA TAG", "ORIGINAL VALUE", "CLEANED VALUE", "RESULT"],
                rows,
            )
        else:
            console.print("No metadata differences found.")

        summary_rows.append([
            label,
            counts["REMOVED"],
            counts["CHANGED"],
            counts["ADDED"],
            counts["UNCHANGED"],
            sum(counts.values()),
        ])

    print("\n========== COMPARISON SUMMARY ==========")

    print_table(
        ["CLEANER", "REMOVED", "CHANGED", "ADDED", "UNCHANGED", "TOTAL"],
        summary_rows,
    )


def compare_between_cleaners(image_records):
    """
    Show only the metadata fields that the cleaners handled differently,
    for any number of cleaners (for example, one removed it and another
    left it alone). Fields every cleaner treated the same way are skipped.
    """
    original = image_records["ORIGINAL"]["metadata"]
    cleaners = {
        label: record["metadata"]
        for label, record in image_records.items()
        if label != "ORIGINAL"
    }

    print("\n========== CLEANER DIFFERENCES ==========")

    if len(cleaners) < 2:
        console.print("At least two cleaners are needed for this comparison.")
        return

    rows = []

    for key in sorted(set(original).union(*cleaners.values())):
        statuses = [get_status(key, original, cleaned) for cleaned in cleaners.values()]

        if len(set(statuses)) == 1:
            continue

        cells = [
            f"{status}: {format_value(cleaned[key])}"
            if status in ("CHANGED", "ADDED")
            else status
            for status, cleaned in zip(statuses, cleaners.values())
        ]

        rows.append([key, original.get(key, "<not present>"), *cells])

    if not rows:
        console.print("All cleaners handled every metadata field the same way.")
        return

    print(f"{len(rows)} fields were handled differently by at least one cleaner.")

    print_table(["METADATA TAG", "ORIGINAL VALUE", *cleaners], rows)


def print_remaining_metadata(image_records):
    """List every metadata field still present in each cleaned file."""
    original = image_records["ORIGINAL"]["metadata"]

    print("\n========== REMAINING IN CLEANED FILES ==========")
    print("Every metadata field still present after cleaning.")
    print("File-level/structural fields and the JFIF header are excluded.")

    for label, record in image_records.items():
        if label == "ORIGINAL":
            continue

        cleaned = record["metadata"]
        rows = [
            [key, value, get_status(key, original, cleaned)]
            for key, value in sorted(cleaned.items())
            if not is_structural(key, REMAINING_IGNORED_GROUPS)
        ]

        print(f"\n--- {label}: {len(rows)} field(s) remaining ---")

        if rows:
            print_table(["METADATA TAG", "VALUE", "VS ORIGINAL"], rows)
        else:
            console.print("No metadata fields remain.")


def segment_note(segment):
    """Return a short description of a leftover APPn/COM segment."""
    if segment["name"] == "COM":
        return "JPEG comment (free text)"

    for prefix, note in SEGMENT_NOTES:
        if segment["ident"].startswith(prefix):
            return note

    return "unrecognized segment"


def print_segment_inventory(image_records):
    """List raw APPn/COM segments left in each cleaned file."""
    print("\n========== SEGMENTS REMAINING IN CLEANED FILES ==========")
    print("Read directly from the JPEG structure, independent of ExifTool.")

    rows = []
    warnings = []

    for label, record in image_records.items():
        if label == "ORIGINAL":
            continue

        segments = record["fingerprint"]["segments"]

        if not segments:
            rows.append([label, "(none)", "", "", ""])

        for segment in segments:
            rows.append([
                label,
                segment["name"],
                segment["bytes"],
                segment["ident"],
                segment_note(segment),
            ])

        extra = [s for s in segments if not s["ident"].startswith("JFIF")]

        if extra:
            warnings.append(
                f"WARNING [{label}]: {len(extra)} non-JFIF segment(s) remain"
            )

    print_table(["CLEANER", "SEGMENT", "BYTES", "IDENTIFIER", "NOTE"], rows)

    for warning in warnings:
        console.print(warning)


def print_image_data_verification(image_records):
    """Print one PASS/FAIL row per cleaner for the compressed image data."""
    original_fp = image_records["ORIGINAL"]["fingerprint"]
    rows = []

    for label, record in image_records.items():
        if label == "ORIGINAL":
            continue

        result = verify_image_data(original_fp, record["fingerprint"])

        rows.append([
            label,
            "PASS" if result["image_data_identical"] else "FAIL",
            result["first_difference"] or "none",
        ])

    print("\n========== IMAGE DATA INTEGRITY ==========")
    print("PASS = quantization tables, Huffman tables, frame/scan headers and")
    print("compressed data are byte-identical (not decoded or recompressed).")
    print("PASS does not cover Orientation or ICC/Adobe segments; see the")
    print("rendering-related section below.")

    print_table(["CLEANER", "IMAGE DATA", "FIRST DIFFERENCE"], rows)

    for label, record in image_records.items():
        remaining = record["fingerprint"]["trailing_bytes"]

        if label != "ORIGINAL" and remaining:
            console.print(f"WARNING [{label}]: {remaining} bytes remain after EOI")


def get_orientation_values(metadata):
    """Return every Orientation value found in the metadata."""
    return [
        value
        for key, value in metadata.items()
        if key.split(":")[-1].lower() == "orientation"
    ]


def is_normal_orientation(value):
    """True if an Orientation value means 'display as stored'."""
    return str(value).strip().lower() in ("horizontal (normal)", "normal", "1")


def has_segment(fingerprint, prefix):
    """True if the file contains an APPn/COM segment starting with prefix."""
    return any(s["ident"].startswith(prefix) for s in fingerprint["segments"])


def print_rendering_changes(image_records):
    """
    Report metadata that does not change the compressed bytes but can change
    how the picture is displayed (rotation and color interpretation).
    """
    original = image_records["ORIGINAL"]
    rows = []

    for label, record in image_records.items():
        if label == "ORIGINAL":
            continue

        original_values = get_orientation_values(original["metadata"])
        cleaned_values = get_orientation_values(record["metadata"])

        if (
            original_values
            and not cleaned_values
            and any(not is_normal_orientation(v) for v in original_values)
        ):
            effect = "WARNING: orientation lost, image may display rotated or flipped"
        else:
            effect = "no visible effect"

        rows.append([
            label,
            "Orientation",
            ", ".join(map(str, original_values)) or "not present",
            ", ".join(map(str, cleaned_values)) or "not present",
            effect,
        ])

        for prefix, name, consequence in RENDERING_SEGMENTS:
            in_original = has_segment(original["fingerprint"], prefix)
            in_cleaned = has_segment(record["fingerprint"], prefix)

            if in_original and not in_cleaned:
                effect = f"WARNING: removed, {consequence}"
            else:
                effect = "no change"

            rows.append([
                label,
                name,
                "present" if in_original else "absent",
                "present" if in_cleaned else "absent",
                effect,
            ])

    print("\n========== RENDERING-RELATED METADATA ==========")
    print("Removing these keeps the image bytes identical but can change display.")

    print_table(["CLEANER", "ITEM", "ORIGINAL", "CLEANED", "EFFECT"], rows)


def print_verification(label, original_inspection, inspection):
    """Report whether each metadata category survived cleaning."""
    print(f"\n--- {label} ---")

    for description, key in VERIFICATION_CATEGORIES.items():
        if inspection[key] and original_inspection[key]:
            result = "STILL DETECTED"
        elif inspection[key]:
            result = "ADDED BY CLEANER (not in original)"
        elif original_inspection[key]:
            result = "NO LONGER DETECTED"
        else:
            result = "NOT PRESENT IN ORIGINAL"

        print(f"{description}: {result}")


def run_analysis():
    """Run validation, cleaning, inspection, and comparison."""
    validate_jpeg(ORIGINAL_IMAGE)

    image_records = {"ORIGINAL": load_record(ORIGINAL_IMAGE)}

    clean_with_exiftool(ORIGINAL_IMAGE, OUR_CLEANED_IMAGE)
    image_records["EXIFTOOL"] = load_record(OUR_CLEANED_IMAGE)

    for image in get_images():
        image_records[image["label"]] = load_record(image["path"])

    compare_all_images(image_records)
    compare_between_cleaners(image_records)
    print_remaining_metadata(image_records)
    print_segment_inventory(image_records)
    print_image_data_verification(image_records)
    print_rendering_changes(image_records)

    print("\n========== FINAL VERIFICATION ==========")

    original_inspection = image_records["ORIGINAL"]["inspection"]

    for label, record in image_records.items():
        if label != "ORIGINAL":
            print_verification(label, original_inspection, record["inspection"])

    print("\n========== ANALYSIS COMPLETE ==========")


def parse_args():
    """Read command-line options."""
    parser = argparse.ArgumentParser(
        description="Compare metadata cleaners and verify image data integrity."
    )

    parser.add_argument(
        "-o", "--output",
        metavar="PATH",
        nargs="?",
        const=".",
        help=(
            "Write the report to this file or directory instead of the "
            "terminal. With no PATH, a timestamped report is saved in the "
            "current directory."
        ),
    )

    return parser.parse_args()


def resolve_report_path(output):
    """Turn the --output value into a report file path."""
    path = Path(output)

    if path.is_dir() or output.endswith(("/", "\\")):
        path = path / f"metadata_report_{datetime.now():%Y%m%d_%H%M%S}.txt"

    path.parent.mkdir(parents=True, exist_ok=True)

    return path


def main():
    """Print the report to the terminal, or to a file with --output."""
    global console

    args = parse_args()

    if not args.output:
        run_analysis()
        return

    report_path = resolve_report_path(args.output)

    with open(report_path, "w", encoding="utf-8") as file, redirect_stdout(file):
        # A Console picks its color mode when it is created, so make a new
        # plain-text one for the file instead of reusing the terminal one.
        console = Console(
            file=file,
            markup=False,
            width=REPORT_WIDTH,
            color_system=None,
        )
        run_analysis()

    print(f"Report saved to: {report_path}")


if __name__ == "__main__":
    main()