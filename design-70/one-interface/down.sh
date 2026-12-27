cd /tmp/it; for n in a r b; do kill $(cat pid-$n); done; sleep 1; for n in a r b; do ip netns del $n; done
