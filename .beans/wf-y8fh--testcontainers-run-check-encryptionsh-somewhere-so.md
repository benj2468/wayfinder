---
# wf-y8fh
title: 'test(containers): run check-encryption.sh somewhere, so the container encryption check cannot rot'
status: todo
type: task
priority: normal
tags:
    - agent::infra
created_at: 2027-01-01T19:32:03Z
updated_at: 2027-01-01T19:32:03Z
---

🤖 containers/check-encryption.sh (wf-c6nt) is run by nothing: no CI job, no just recipe. It is coupled to the tap's "end-to-end encryption on" log line, wayfinderctl's csr/cert flags and the computed address prefix fd21, so it will break silently at the first change to any of them. Decide where it runs (a just recipe, a CI job, or a nix/tests nspawn test instead) and wire it. Prerequisites: docker with compose, /dev/net/tun, the containers/Dockerfile tap and ctl images (several GB of build), and network access to pull alpine:3 and apk-add iproute2, iputils-ping and tcpdump. If it runs in a job with secrets, pin alpine by digest first (wf-ppn5).
