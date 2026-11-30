"""Build a single-platform OCI archive from a binary and an integrity-pinned npm release."""

import argparse
import base64
import hashlib
import io
import json
import re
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


def package_files(data, name, release):
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    if integrity != release["integrity"]:
        raise ValueError("npm tarball differs from pinned SHA-512 integrity")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name):
        raise ValueError("expected an unscoped npm package name")

    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or
                    len(parts) < 2 or parts[0] != "package" or
                    any(p in ("", ".", "..") or "\\" in p or not p.isprintable() for p in parts)):
                raise ValueError("unexpected npm tar member type or path")
            path = "/".join(parts[1:])
            if path in files:
                raise ValueError("duplicate npm tar member")
            files[path] = archive.extractfile(member).read()
    for path in files:
        if any(str(parent) in files for parent in Path(path).parents):
            raise ValueError("file used as a directory in npm tarball")
    if "package.json" not in files:
        raise ValueError("npm tarball has no package.json")
    metadata = json.loads(files["package.json"])
    if metadata.get("name") != name or metadata.get("version") != release["version"]:
        raise ValueError("npm package identity differs from pinned release")
    return files


def build(args):
    source = json.loads(args.sources.read_bytes())
    name = source["name"]
    release = source["releases"][args.role]
    version = release["version"]
    files = package_files(args.tarball.read_bytes(), name, release)
    package = f"app/node_modules/{name}"
    with io.BytesIO() as data:
        with tarfile.open(fileobj=data, mode="w") as layer:
            add(layer, "app/service", args.binary.read_bytes(), 0o755)
            for path, contents in sorted(files.items()):
                add(layer, f"{package}/{path}", contents)
        layer_bytes = data.getvalue()

    image_type = "application/vnd.oci.image"
    platform = {"architecture": args.arch, "os": "linux"}
    with tarfile.open(args.archive, "x") as archive:
        layer = blob(archive, f"{image_type}.layer.v1.tar", layer_bytes)
        config = blob(archive, f"{image_type}.config.v1+json", encoded({
            **platform, "config": {"Entrypoint": ["/app/service", f"/{package}/package.json"], "User": "65532:65532"},
            "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}
        }))
        manifest_type = f"{image_type}.manifest.v1+json"
        manifest = blob(archive, manifest_type, encoded({
            "schemaVersion": 2, "mediaType": manifest_type, "config": config, "layers": [layer]
        }))
        manifest.update(platform=platform, annotations={
            "org.opencontainers.image.ref.name": version,
            "io.containerd.image.name": f"example.invalid/remediation/service:{version}"
        })
        add(archive, "oci-layout", encoded({"imageLayoutVersion": "1.0.0"}))
        add(archive, "index.json", encoded({
            "schemaVersion": 2, "mediaType": f"{image_type}.index.v1+json", "manifests": [manifest]
        }))
    return manifest["digest"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("arch")
    parser.add_argument("sources", type=Path)
    parser.add_argument("role", choices=("affected", "fixed"))
    parser.add_argument("tarball", type=Path)
    parser.add_argument("archive", type=Path)
    print(build(parser.parse_args()))
