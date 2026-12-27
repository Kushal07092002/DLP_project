#!/usr/bin/env python3
"""
Package SecureData Chrome Extension for Distribution (.zip)
-----------------------------------------------------------
Builds a standalone, ready-to-share Chrome Extension ZIP pointing to your
deployed Render HTTPS backend WITHOUT modifying your local dev files.

Usage:
    python3 scripts/package_extension.py \
      --backend-url https://securedata-api.onrender.com \
      --api-key YOUR_RENDER_EXTENSION_API_KEY \
      --output dist/securedata-extension.zip
"""

from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT_ROOT / "extension"


def _patch_backend_url(content: str, backend_url: str) -> str:
    return content.replace("http://127.0.0.1:5001", backend_url)


def _patch_api_key(content: str, api_key: str) -> str:
    return content.replace("securedata-dev-extension-key-change-me", api_key)


def package_extension(backend_url: str, api_key: str, output_path: Path) -> None:
    clean_url = backend_url.strip().rstrip("/")
    parsed = urlparse(clean_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid backend URL: {backend_url}")

    host_origin = f"{parsed.scheme}://{parsed.netloc}/*"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(EXTENSION_DIR.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(EXTENSION_DIR)
            arcname = str(rel)

            if arcname == "manifest.json":
                manifest = json.loads(file_path.read_text(encoding="utf-8"))
                hosts = list(manifest.get("host_permissions", []))
                if host_origin not in hosts:
                    hosts.append(host_origin)
                manifest["host_permissions"] = hosts
                zf.writestr(arcname, json.dumps(manifest, indent=2) + "\n")
                continue

            if arcname in {"scripts/background.js", "popup/popup.js"}:
                text = file_path.read_text(encoding="utf-8")
                text = _patch_backend_url(text, clean_url)
                if api_key:
                    text = _patch_api_key(text, api_key)
                zf.writestr(arcname, text)
                continue

            if arcname == "popup/popup.html":
                text = file_path.read_text(encoding="utf-8")
                text = _patch_backend_url(text, clean_url)
                zf.writestr(arcname, text)
                continue

            zf.write(file_path, arcname=arcname)

    print(f"Packaged extension -> {output_path}")
    print(f"Configured backend -> {clean_url}")
    print(f"Added host permission -> {host_origin}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Package SecureData Chrome Extension ZIP.")
    parser.add_argument(
        "--backend-url",
        required=True,
        help="Deployed backend HTTPS base URL (e.g. https://securedata-api.onrender.com)",
    )
    parser.add_argument(
        "--api-key",
        default="",
        help="Production EXTENSION_API_KEY configured on Render (optional; can be set in popup)",
    )
    parser.add_argument(
        "--output",
        default=str(PROJECT_ROOT / "dist" / "securedata-extension.zip"),
        help="Output zip path (default: dist/securedata-extension.zip)",
    )
    args = parser.parse_args()
    package_extension(args.backend_url, args.api_key, Path(args.output))


if __name__ == "__main__":
    main()
