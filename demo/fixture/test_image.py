import base64
import hashlib
import io
import json
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from image import add, build, package_files


class ReleaseArchiveTests(unittest.TestCase):
    def make_archive(self, extra=None):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            add(archive, "package/package.json", json.dumps({"name": "sample", "version": "1.0"}).encode())
            add(archive, "package/lib/data", b"original bytes")
            if extra:
                archive.addfile(extra)
        packed = data.getvalue()
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(packed).digest()).decode()
        return packed, {"version": "1.0", "integrity": integrity}

    def test_preserves_published_files_in_image(self):
        data, release = self.make_archive()
        with TemporaryDirectory() as temp:
            path = Path(temp)
            args = SimpleNamespace(arch="amd64", binary=path / "service", sources=path / "sources.json",
                                   tarball=path / "package.tgz", archive=path / "image.tar", role="fixed")
            args.binary.write_bytes(b"fixture")
            args.sources.write_text(json.dumps({"name": "sample", "releases": {"fixed": release}}))
            args.tarball.write_bytes(data)
            digest = build(args)
            with tarfile.open(args.archive) as image:
                index = json.load(image.extractfile("index.json"))
                self.assertEqual(index["manifests"][0]["digest"], digest)
                manifest = json.load(image.extractfile(digest.replace("sha256:", "blobs/sha256/")))
                layer = manifest["layers"][0]["digest"].replace("sha256:", "blobs/sha256/")
                with tarfile.open(fileobj=image.extractfile(layer)) as rootfs:
                    prefix = "app/node_modules/sample/"
                    self.assertEqual(set(rootfs.getnames()), {"app/service", prefix + "package.json", prefix + "lib/data"})
                    self.assertEqual(rootfs.extractfile(prefix + "lib/data").read(), b"original bytes")

    def test_corrupted_archive_rejected_before_parsing(self):
        data, release = self.make_archive()
        with self.assertRaisesRegex(ValueError, "SHA-512"):
            package_files(b"corrupt" + data, "sample", release)

    def test_metadata_must_match_pin(self):
        data, release = self.make_archive()
        for name, version in (("other", "1.0"), ("sample", "2.0")):
            with self.subTest(name=name, version=version), self.assertRaisesRegex(ValueError, "identity"):
                package_files(data, name, {**release, "version": version})

    def test_rejects_unsafe_or_ambiguous_members(self):
        for path, kind in (
            ("package/../escape", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
            ("package/link", tarfile.SYMTYPE), ("package/link", tarfile.LNKTYPE),
            ("package/package.json", tarfile.REGTYPE), ("package/lib", tarfile.REGTYPE),
        ):
            member = tarfile.TarInfo(path)
            member.type = kind
            data, release = self.make_archive(member)
            with self.subTest(path=path, kind=kind), self.assertRaises(ValueError):
                package_files(data, "sample", release)
