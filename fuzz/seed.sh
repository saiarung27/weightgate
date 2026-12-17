#!/usr/bin/env bash
# Builds seed corpora for the fuzz targets from the test fixtures.
set -euo pipefail
cd "$(dirname "$0")"
fx=../tests/fixtures
rm -rf corpus && mkdir -p corpus/{bundle,keyless_bundle,manifest,license,receipt,policy}
for s in "$fx"/sigs/*.sig "$fx"/models/with-sig-inside/model.sig "$fx"/oms-upstream/*/model.sig; do
  n=$(basename "$(dirname "$s")")_$(basename "$s")
  cp "$s" corpus/bundle/"$n"
  cp "$s" corpus/keyless_bundle/"$n"
  python3 -c 'import sys,json,base64; print(base64.b64decode(json.load(open(sys.argv[1]))["dsseEnvelope"]["payload"]).decode(), end="")' "$s" > corpus/manifest/"$n".json
done
for f in "$fx"/models/single/*; do printf '\x00' | cat - "$f" > "corpus/license/gguf_$(basename "$f")"; done
printf '\x01' | cat - "$fx"/models/single/tiny.safetensors > corpus/license/st
printf '\x02' | cat - "$fx"/models/dir-model/README.md > corpus/license/card
cp ../examples/policy.json corpus/policy/
echo '{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"keyid":"","sig":"MEUCIQ=="}]}' > corpus/receipt/env.json
echo "seeded $(find corpus -type f | wc -l) files"
