"""Resolve and verify the exact OCI descriptor and runnable manifest in docker save."""
import hashlib
import json
import re
import sys
import tarfile


def resolve(archive, scanned_id):
    def valid(digest):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError("invalid OCI digest")
        return digest

    def read_blob(tf, digest):
        valid(digest)
        data = tf.extractfile("blobs/" + digest.replace(":", "/")).read()
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("OCI blob digest mismatch")
        return json.loads(data)

    with tarfile.open(archive, "r:gz") as tf:
        index = json.load(tf.extractfile("index.json"))
        descriptors = index["manifests"]
        if len(descriptors) != 1:
            raise ValueError("expected exactly one saved image descriptor")
        tag_digest = valid(descriptors[0]["digest"])
        tag = read_blob(tf, tag_digest)
        children = tag.get("manifests")
        if children is not None:
            platform = [
                m for m in children if m.get("platform", {}).get("os") == "linux"
                and m.get("platform", {}).get("architecture") == "amd64"
            ]
            if len(platform) != 1:
                raise ValueError("expected one linux/amd64 manifest")
            manifest_digest = valid(platform[0]["digest"])
            manifest = read_blob(tf, manifest_digest)
        else:
            manifest_digest = tag_digest
            manifest = tag
        config_digest = valid(manifest["config"]["digest"])
        config = read_blob(tf, config_digest)
        if config["os"] != "linux" or config["architecture"] != "amd64":
            raise ValueError("unexpected image platform")
        if scanned_id not in (tag_digest, config_digest):
            raise ValueError("saved descriptor or config does not match scanned image ID")
        return {
            "tag_digest": tag_digest,
            "manifest_digest": manifest_digest,
            "config_digest": config_digest,
        }


if __name__ == "__main__":
    print(json.dumps(resolve(sys.argv[1], sys.argv[2])))
