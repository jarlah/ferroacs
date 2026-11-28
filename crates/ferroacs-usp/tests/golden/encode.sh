#!/usr/bin/env bash
# Re-encodes the hand-written agent fixtures (*.txtpb) into wire bytes (*.bin) with protoc, an
# encoder independent of ferroacs' prost code. Run from the dev shell: `just usp-golden`.
set -euo pipefail
cd "$(dirname "$0")"
P=../../proto
for f in agent/*.txtpb; do
  grep -v '^#' "$f" | protoc -I"$P" --encode=usp.Msg usp-msg-1-5.proto > "${f%.txtpb}.bin"
done
for f in records/*.txtpb; do
  grep -v '^#' "$f" | python3 -c '
import re, sys
src = sys.stdin.read()
def splice(m):
    data = open(m.group(1), "rb").read()
    return "\"" + "".join("\\%03o" % b for b in data) + "\""
sys.stdout.write(re.sub(r"@([^@]+)@", splice, src))
' | protoc -I"$P" --encode=usp_record.Record usp-record-1-5.proto > "${f%.txtpb}.bin"
done
echo "encoded $(ls agent/*.bin records/*.bin | wc -l) fixtures"
