cd /tmp/it; for i in 1 2 3; do timeout 9 ip netns exec b python3 tcp.py s & S=$!; sleep .5; timeout 8 ip netns exec a python3 tcp.py c ${1:-10.9.0.2} 5 2>&1 | tail -1; wait $S; done
