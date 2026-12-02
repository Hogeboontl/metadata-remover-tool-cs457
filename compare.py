import argparse
import hashlib
import json
import os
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

# Keyword-based detection 
FACE_KEYWORDS = [
    "face", "region", "mwg-rs", "mwg-r", "displayname",
    "emaildigest", "facial", "biometric",
]

# Focused ExifTool queries run against every image.
EXIFTOOL_QUERIES = {
    "gps": ["-gps:all"],
    "camera": [
        "-Make", "-Model", "-LensModel", "-LensInfo",
        "-SerialNumber", "-BodySerialNumber", "-LensSerialNumber",
    ],
    "thumbnails": ["-ThumbnailImage", "-PreviewImage"],
    "additional": ["-IPTC:all", "-Photoshop:all", "-Comment"],
    "author": [
        "-Artist", "-Author", "-Creator", "-Copyright", "-By-line",
        "-Credit", "-OwnerName", "-CameraOwnerName", "-Rights", "-XPAuthor",
    ],
}

VERIFICATION_CATEGORIES = {
    "GPS metadata": "gps",
    "Camera/lens metadata": "camera",
    "Thumbnail/preview data": "thumbnails",
    "IPTC/Photoshop/comment metadata": "additional",
    "Facial identification metadata": "faces",
    "Author metadata": "author",
}

MARKER_NAMES = {0xDB: "DQT", 0xC4: "DHT", 0xDA: "SOS", 0xDD: "DRI", 0xCC: "DAC"}

# Table width used when the report is written to a file.
REPORT_WIDTH = 160

console = Console(markup=False)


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
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr or f"ExifTool failed: {arguments}")

    return result.stdout


def validate_jpeg(path):
    """Confirm that a file exists and begins with a JPEG signature."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as file:
        if file.read(3) != b"\xFF\xD8\xFF":
            raise ValueError(f"Invalid JPEG file: {path}")


# ---------- Metadata inspection ----------

def load_metadata(path):
    """Load recognized and unknown metadata using ExifTool."""
    output = run_exiftool([
        "-json", "-U", "-G0:1:2:3:4", "-s", "-struct", "-ee3",
        "-api", "RequestAll=3", path,
    ])

    records = json.loads(output)

    return records[0] if records else {}


def filter_metadata(metadata, keywords):
    """Return metadata fields whose names contain any supplied keyword."""
    return {
        key: value
        for key, value in metadata.items()
        if any(word in key.lower() for word in keywords)
    }


def inspect_metadata(metadata, path):
    """Run the focused ExifTool queries and keyword searches for one image."""
    inspection = {
        name: run_exiftool(arguments + ["-a", "-G1", "-s", path]).strip()
        for name, arguments in EXIFTOOL_QUERIES.items()
    }

    inspection["faces"] = filter_metadata(metadata, FACE_KEYWORDS)
    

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


def get_jpeg_fingerprint(path):
    """
    Hash every part of the JPEG that makes up the image itself:
    quantization tables, Huffman tables, frame header, scan header,
    and the entropy-coded compressed data. APPn and COM segments
    (EXIF, XMP, ICC, JFIF, IPTC, comments, MPF) are skipped because
    they are metadata, not image data.

    Anything after the final EOI marker is counted separately.
    """
    with open(path, "rb") as file:
        data = file.read()

    if data[:2] != b"\xFF\xD8":
        raise ValueError(f"Not a JPEG: {path}")

    parts = []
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

        if not (0xE0 <= marker <= 0xEF or marker == 0xFE):
            parts.append((marker_label(marker), sha256(data[start:end])))

        pos = end

        if marker == 0xDA:
            scan_end = find_scan_end(data, pos)
            parts.append(("SCAN", sha256(data[pos:scan_end])))
            pos = scan_end

    if not found_eoi:
        raise ValueError(f"JPEG EOI marker not found: {path}")

    return {"parts": parts, "trailing_bytes": len(data) - pos}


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

    print_table(["CLEANER", "IMAGE DATA", "FIRST DIFFERENCE"], rows)

    for label, record in image_records.items():
        remaining = record["fingerprint"]["trailing_bytes"]

        if label != "ORIGINAL" and remaining:
            console.print(f"WARNING [{label}]: {remaining} bytes remain after EOI")


def print_verification(label, original_inspection, inspection):
    """Report whether each metadata category survived cleaning."""
    print(f"\n--- {label} ---")

    for description, key in VERIFICATION_CATEGORIES.items():
        if inspection[key]:
            result = "STILL DETECTED"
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
    print_image_data_verification(image_records)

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