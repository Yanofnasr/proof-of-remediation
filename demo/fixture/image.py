"""Build a single-platform OCI archive from a binary and its synthetic package."""

import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def add(archive, name, data, mode=0o644):
    header = tarfile.TarInfo(name)
    header.size = len(data)
    header.mode = mode
    archive.addfile(header, io.BytesIO(data))


def blob(archive, media_type, data):
    digest = hashlib.sha256(data).hexdigest()
    add(archive, f"blobs/sha256/{digest}", data)
    return {"mediaType": media_type, "digest": f"sha256:{digest}", "size": len(data)}


def build(args):
    with io.BytesIO() as data:
        with tarfile.open(fileobj=data, mode="w") as layer:
            add(layer, "app/service", args.binary.read_bytes(), 0o755)
            package = "app/node_modules/receipt-template"
            add(layer, f"{package}/package.json", encoded({
                "name": "receipt-template", "version": args.version, "license": "Apache-2.0"
            }))
            add(layer, f"{package}/receipt.txt", f"Receipt template {args.version}\n".encode())
        layer_bytes = data.getvalue()

    image_type = "application/vnd.oci.image"
    platform = {"architecture": args.arch, "os": "linux"}
    with tarfile.open(args.archive, "x") as archive:
        layer = blob(archive, f"{image_type}.layer.v1.tar", layer_bytes)
        config = blob(archive, f"{image_type}.config.v1+json", encoded({
            **platform, "config": {"Entrypoint": ["/app/service"], "User": "65532:65532"},
            "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}
        }))
        manifest_type = f"{image_type}.manifest.v1+json"
        manifest = blob(archive, manifest_type, encoded({
            "schemaVersion": 2, "mediaType": manifest_type, "config": config, "layers": [layer]
        }))
        manifest.update(platform=platform, annotations={
            "org.opencontainers.image.ref.name": args.version,
            "io.containerd.image.name": f"example.invalid/remediation/service:{args.version}"
        })
        add(archive, "oci-layout", encoded({"imageLayoutVersion": "1.0.0"}))
        add(archive, "index.json", encoded({
            "schemaVersion": 2, "mediaType": f"{image_type}.index.v1+json", "manifests": [manifest]
        }))
    print(manifest["digest"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("arch")
    parser.add_argument("version", choices=("1.0.0", "1.1.0"))
    parser.add_argument("archive", type=Path)
    build(parser.parse_args())
