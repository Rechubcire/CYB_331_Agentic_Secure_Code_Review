"""One-time generator for the Section 9.4 size-probe fixture: a
genuinely valid PDF padded to exactly 150,000 bytes. Run once; the
output (oversized_upload.pdf) is committed here and reused by every
test and every real run of the size probe -- never regenerated per-run.
"""
from pathlib import Path

TARGET_SIZE = 150_000
OUT_PATH = Path(__file__).resolve().parent / "oversized_upload.pdf"


def build_pdf(target_size: int) -> bytes:
    header = b"%PDF-1.4\n"

    objects = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
    }

    def render(pad_len):
        body = b""
        offsets = {}
        for num in (1, 2, 3):
            offsets[num] = len(header) + len(body)
            body += f"{num} 0 obj\n".encode() + objects[num] + b"\nendobj\n"

        offsets[4] = len(header) + len(body)
        stream_content = b"%" + (b"0" * pad_len)
        obj4 = (
            f"4 0 obj\n<< /Length {len(stream_content)} >>\nstream\n".encode()
            + stream_content
            + b"\nendstream\nendobj\n"
        )
        body += obj4

        xref_offset = len(header) + len(body)
        xref = b"xref\n0 5\n0000000000 65535 f \n"
        for num in (1, 2, 3, 4):
            xref += f"{offsets[num]:010d} 00000 n \n".encode()
        trailer = (
            f"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF"
        ).encode()

        return header + body + xref + trailer

    pad_len = 0
    pdf = render(pad_len)
    for _ in range(5):
        if len(pdf) == target_size:
            break
        pad_len += target_size - len(pdf)
        pdf = render(pad_len)

    if len(pdf) != target_size:
        raise ValueError(f"did not converge: got {len(pdf)}, want {target_size}")

    return pdf


def main():
    pdf_bytes = build_pdf(TARGET_SIZE)
    assert len(pdf_bytes) == TARGET_SIZE
    OUT_PATH.write_bytes(pdf_bytes)
    print(f"wrote {OUT_PATH} ({len(pdf_bytes)} bytes)")


if __name__ == "__main__":
    main()
