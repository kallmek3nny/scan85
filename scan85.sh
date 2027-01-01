#!/bin/zsh
set -x
DUR=${SCAN_DUR:-2100}
python3 -c "import base64,gzip;open('litellm_hunt.mjs','wb').write(gzip.decompress(base64.b64decode(open('litellm_hunt.mjs.gz.b64').read())))"
mkdir -p out9 outlit
node --max-old-space-size=384 9rhunt.mjs stock --tier 4 --shard 9200 --conc 600 --timeout 600 --out out9 > scan9.log 2>&1 &
P1=$!
node --max-old-space-size=384 litellm_hunt.mjs scan --random 200000000 --seed 94100 --port 4000 --conc 500 --timeout 600 --out outlit > scanlit.log 2>&1 &
P2=$!
sleep $DUR
kill $P1 $P2 2>/dev/null
sleep 2
for f in loot hits raw_keys working_keys; do cp out9/$f.jsonl $f-9.jsonl 2>/dev/null || touch $f-9.jsonl; done
cp outlit/litellm_hits.jsonl lit-hits.jsonl 2>/dev/null || touch lit-hits.jsonl
cp outlit/litellm_loot.jsonl lit-loot.jsonl 2>/dev/null || touch lit-loot.jsonl
cp outlit/litellm_import.jsonl lit-import.jsonl 2>/dev/null || touch lit-import.jsonl
tail -5 scan9.log; echo ---; tail -5 scanlit.log
echo DONE
exit 0
