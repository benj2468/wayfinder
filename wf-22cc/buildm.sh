#!/bin/bash
# build.sh KEYS NAME : wheel of /tmp/k/m with the key cache capped, tree restored after
source /tmp/env.sh; cd /tmp/k/m
cp libs/wayfinder/src/auth/mod.rs /tmp/k/mod.bak; cp libs/wayfinder/src/lib.rs /tmp/k/lib.bak
sed -i "s/^pub const MAX_NEIGHBOR_KEYS: usize = 64;/pub const MAX_NEIGHBOR_KEYS: usize = $1;/" libs/wayfinder/src/auth/mod.rs
sed -i "0,/neighbor_keys: 64,/s//neighbor_keys: $1,/" libs/wayfinder/src/lib.rs
[ -n "$LAZY" ] && sed -i "939s/false/true/" libs/wayfinder/src/lib.rs
(cd libs/wayfinder-py && CARGO_TARGET_DIR=/tmp/k/target uvx maturin build --release -o /tmp/k/w_$2 2>&1 | grep -E "^error|Built|-->" | head)
cp /tmp/k/mod.bak libs/wayfinder/src/auth/mod.rs; cp /tmp/k/lib.bak libs/wayfinder/src/lib.rs
rm -rf /tmp/k/p_$2; python3 -m pip install -q --no-deps --target /tmp/k/p_$2 /tmp/k/w_$2/*.whl 2>/dev/null
