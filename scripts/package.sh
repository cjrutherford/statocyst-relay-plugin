#!/usr/bin/env bash
# Usage: REPO=owner/statocyst-relay-plugin scripts/package.sh <version> [changelog]
# Builds one zip per Jellyfin ABI (see build.yaml) into dist/ and updates manifest.json (Jellyfin repository manifest).
# <version> is x.y.z (stable, writes manifest.json) or x.y.z-beta.N (writes manifest-beta.json).
# The manifest versions get a 4th component from build.yaml's `revision` (REV, 0 for 10.10 and 1 for 12):
#   stable  x.y.z        -> x.y.z.REV
#   beta    x.y.z-beta.N -> x.y.z.(100 + 2*N + REV)   (Jellyfin versions are 4 numeric parts; 2*N keeps the two builds apart)
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:?usage: package.sh <version> [changelog]}"
CHANGELOG="${2:-Release $VERSION}"
REPO="${REPO:-OWNER/statocyst-relay-plugin}"
if [[ "$VERSION" =~ ^([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  BASE="${BASH_REMATCH[1]}"; BETA=""; MANIFEST=manifest.json
elif [[ "$VERSION" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-beta\.([0-9]{1,3})$ ]]; then
  BASE="${BASH_REMATCH[1]}"; BETA="${BASH_REMATCH[2]}"; MANIFEST=manifest-beta.json
else
  echo "version must be x.y.z or x.y.z-beta.N" >&2; exit 2
fi
export MANIFEST
command -v python3 >/dev/null && python3 -c 'import yaml' 2>/dev/null || { echo "need python3 with PyYAML" >&2; exit 2; }
command -v zip >/dev/null || { echo "need zip" >&2; exit 2; }
PROJ=src/Jellyfin.Plugin.StatocystRelay
rm -rf dist; mkdir -p dist
meta() { python3 -I -c 'import sys,yaml;d=yaml.safe_load(open("build.yaml"));print(eval(sys.argv[1]))' "$1"; }
NBUILDS=$(meta 'len(d["builds"])')
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
for i in $(seq 0 $((NBUILDS-1))); do
  FW=$(meta "d['builds'][$i]['framework']"); ABI=$(meta "d['builds'][$i]['targetAbi']")
  REV=$(meta "d['builds'][$i]['revision']"); SUF=$(meta "d['builds'][$i]['suffix']")
  if [[ -n "$BETA" ]]; then FULL="$BASE.$((100 + 2 * 10#$BETA + REV))"; else FULL="$BASE.$REV"; fi
  PUB="dist/publish-$SUF"
  dotnet publish "$PROJ" -c Release -f "$FW" -o "$PUB" -p:Version="$FULL" -p:AssemblyVersion="$FULL" -p:FileVersion="$FULL" \
    -p:DebugType=None -p:DebugSymbols=false >/dev/null
  STAGE="dist/stage-$SUF"; mkdir -p "$STAGE"
  while read -r f; do cp "$PUB/$f" "$STAGE/"; done < <(python3 -I -c 'import yaml;print("\n".join(yaml.safe_load(open("build.yaml"))["artifacts"]))')
  ZIP="statocyst-relay_${FULL}_${SUF}.zip"
  (cd "$STAGE" && zip -q -X -9 "../$ZIP" ./*)
  MD5=$(md5sum "dist/$ZIP" | cut -d' ' -f1 | tr a-f A-F)
  URL="https://github.com/$REPO/releases/download/v$VERSION/$ZIP"
  python3 -I - "$FULL" "$CHANGELOG" "$ABI" "$URL" "$MD5" "$STAMP" <<'PY'
import json, os, sys, yaml
full, changelog, abi, url, md5, stamp = sys.argv[1:7]
b = yaml.safe_load(open("build.yaml"))
entry = {"version": full, "changelog": changelog, "targetAbi": abi, "sourceUrl": url, "checksum": md5, "timestamp": stamp}
mf = os.environ["MANIFEST"]
m = json.load(open(mf)) if os.path.exists(mf) else []
p = next((x for x in m if x.get("guid") == b["guid"]), None)
if p is None:
    p = {"guid": b["guid"], "name": b["name"], "description": b["description"], "overview": b["overview"],
         "owner": b["owner"], "category": b["category"], "versions": []}
    m.append(p)
for k in ("name", "description", "overview", "owner", "category"):
    p[k] = b[k]
p["versions"] = [v for v in p["versions"] if v["version"] != full]
p["versions"].insert(0, entry)
p["versions"].sort(key=lambda v: tuple(int(x) for x in v["version"].split(".")), reverse=True)
json.dump(m, open(mf, "w"), indent=2); open(mf, "a").write("\n")
PY
  echo "$ZIP  md5=$MD5  targetAbi=$ABI"
  rm -rf "$PUB" "$STAGE"
done
python3 -I -c 'import json,sys;json.load(open(sys.argv[1]))' "$MANIFEST" && echo "$MANIFEST ok"
