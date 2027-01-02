---
# wf-x211
title: 'fix(test): a switch port added after disconnect_port can take a live port''s id'
status: todo
type: bug
priority: low
tags:
    - agent::routing
created_at: 2027-01-02T14:18:29Z
updated_at: 2027-01-02T14:18:29Z
---

Switch::add_port numbers a new port PortId(self.ports.len()) (libs/wayfinder-test/src/switch.rs). After Switch::disconnect_port removes any port but the last, len() names an id still in use, and the insert silently replaces that live port: its node goes deaf and mute, and its taps now watch the new one. TestHarness never hits it (reconnect_machine leaves the dead ports in place and never calls disconnect_port), so only a test driving a Switch directly can. Found beside wf-ssyp. Fix: a next_id counter on Switch; test: add three ports, disconnect port 0, add one, assert it gets a fresh id and port 2 still delivers.
