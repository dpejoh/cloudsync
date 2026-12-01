#!/usr/bin/env bash
set -euo pipefail

cloudsync_output=${1:-dist/release-image}
cloudsync_staging=$(mktemp -d)
trap 'rm -rf "$cloudsync_staging"' EXIT
cloudsync_syft='anchore/syft:v1.44.0@sha256:86fde6445b483d902fe011dd9f68c4987dd94e07da1e9edc004e3c2422650de6'
cloudsync_version=$(node -p 'require("./plugin/manifest.json").version')

build_archive() {
  local pass=$1
  local raw="$cloudsync_staging/$pass.raw.tar"
  local layout="$cloudsync_staging/$pass-layout"
  local -a entries=(blobs index.json)
  mkdir "$layout"
  docker buildx build --platform linux/amd64 --network none --no-cache --provenance=false --sbom=false \
    --build-arg SOURCE_DATE_EPOCH=0 --file deploy/Dockerfile --tag "cloudsync-local:$cloudsync_version" \
    --output "type=oci,dest=$raw,rewrite-timestamp=true" .
  tar -xf "$raw" -C "$layout"
  if [[ -f "$layout/manifest.json" ]]; then entries+=(manifest.json); fi
  entries+=(oci-layout)
  tar -C "$layout" --format=ustar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --mode=u=rwX,go=rX -cf "$cloudsync_staging/$pass.oci.tar" "${entries[@]}"
}

build_archive first
build_archive second
cmp "$cloudsync_staging/first.oci.tar" "$cloudsync_staging/second.oci.tar"
cloudsync_bundle="$cloudsync_staging/artifacts"
mkdir "$cloudsync_bundle"
cp "$cloudsync_staging/first.oci.tar" "$cloudsync_bundle/cloudsync-server.oci.tar"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e SYFT_CHECK_FOR_APP_UPDATE=false -e XDG_CACHE_HOME=/tmp \
  --tmpfs /tmp:rw,noexec,nosuid,nodev -v "$cloudsync_bundle:/images:ro" "$cloudsync_syft" \
  scan oci-archive:/images/cloudsync-server.oci.tar -o cyclonedx-json > "$cloudsync_staging/image-sbom.json"
node --input-type=module - "$cloudsync_staging/image-sbom.json" "$cloudsync_bundle/cloudsync-server.oci.cdx.json" "$cloudsync_version" <<'JS'
import { readFileSync, writeFileSync } from "node:fs";
const sbom = JSON.parse(readFileSync(process.argv[2], "utf8"));
if (sbom.bomFormat !== "CycloneDX" || !Array.isArray(sbom.components) || sbom.components.length === 0) throw new Error("Invalid image SBOM");
if (!sbom.components.some(({ name, version }) => name === "cloudsync-server" && version === process.argv[4])) throw new Error("Image SBOM omits the CloudSync server release component");
delete sbom.serialNumber;
delete sbom.metadata.timestamp;
writeFileSync(process.argv[3], `${JSON.stringify(sbom, null, 2)}\n`);
JS
cp LICENSE THIRD_PARTY_NOTICES.md "$cloudsync_bundle/"
(cd "$cloudsync_bundle" && sha256sum LICENSE THIRD_PARTY_NOTICES.md cloudsync-server.oci.cdx.json cloudsync-server.oci.tar > SHA256SUMS)
mkdir -p "$cloudsync_output"
cp "$cloudsync_bundle/"* "$cloudsync_output/"
(cd "$cloudsync_output" && sha256sum --check SHA256SUMS)
