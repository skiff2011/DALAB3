from __future__ import annotations

import pathlib
import sys

import grpc_tools
from grpc_tools import protoc


ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTO_DIR = ROOT / "proto"
OUT_DIR = ROOT / "generated"
GRPC_TOOLS_INCLUDE = pathlib.Path(grpc_tools.__file__).resolve().parent / "_proto"


def generate() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    init_file = OUT_DIR / "__init__.py"
    if not init_file.exists():
        init_file.write_text("", encoding="ascii")

    proto_files = sorted(str(path) for path in PROTO_DIR.glob("*.proto"))
    if not proto_files:
        raise FileNotFoundError(f"No .proto files found in {PROTO_DIR}")

    args = [
        "grpc_tools.protoc",
        f"-I{PROTO_DIR}",
        f"-I{GRPC_TOOLS_INCLUDE}",
        f"--python_out={OUT_DIR}",
        f"--grpc_python_out={OUT_DIR}",
        *proto_files,
    ]
    return protoc.main(args)


if __name__ == "__main__":
    raise SystemExit(generate())
