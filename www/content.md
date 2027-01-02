<!--
  The words on wayfndr.dev. Edit freely; the page's markup lives in
  index.template.html and you never need to open it.

  How this file is read (scripts/render-site.py):

  - "# Section" starts a section. Its name is how the page finds it, so rename
    a section only together with the template.
  - "key: value" lines right under a heading are short fields (a title, a
    button label, a link). Keys are lowercase.
  - "## Title" starts one item in a section's list (a card, a row). Everything
    under it that is not a "key: value" line is its body.
  - Inline markdown works: **bold**, *italic*, `code`, [link](url).
    "- " lines become a bullet list.
  - Some sections are optional: delete one (heading and all) and its block
    disappears from the page. Today that is "Security note".
  - Comments like this one never reach the page.

  The build fails, rather than publishing a broken page, if the template asks
  for a field this file does not have, or this file has a field the template
  never shows. So a typo in a key is caught, not silently dropped.

  House rules: no third-party product names we may not advertise with, and no
  numbers (range, throughput, latency) without a field measurement behind them.
-->

# Meta

title: Wayfinder — Trusted Mesh Networking
description: Self-healing, authenticated mesh routing over any radio, cable or tunnel. Open source.

# Hero

eyebrow: Open source
title: Trusted Mesh
lede: Self-healing, authenticated routing over any radio, cable or tunnel
primary: Try it in your browser
primary_href: /sim/sandbox/
secondary: View on GitHub
secondary_href: https://github.com/benj2468/wayfinder
caption: Links drop, routes re-form

# Network

eyebrow: Network
title: No hub, no bottleneck

## Peer to peer

Every node routes, and re-routes

## Every link at once

One interface for any medium

## One codebase

Same router on microcontrollers and servers

# Security

eyebrow: Security
title: Members only

## Signed membership

Every node holds a signed certificate

## Authenticated routing

Forged or replayed routes are dropped

## Revocation

Evict compromised nodes

# Security note

text: Encryption is off until you turn it on. In strict mode, unicast between Linux nodes with a TAP interface is encrypted end to end, so relays cannot read it. Machines bridged behind a node, and nodes without a TAP interface, are not covered, and strict mode does not carry their unicast. Broadcast and multicast are encrypted hop by hop, so every node that relays them can read them. Routing messages are signed but not encrypted: anyone in range can see which nodes exist and how they connect.

# Applications

eyebrow: Applications
title: Your network, not a provider's

## Robot fleets

ROS 2 discovery and multicast work across the mesh

## Remote infrastructure

Telemetry over inexpensive, low-power radios, with no service contract

## Public safety

No tower, grid or provider required

# Try

eyebrow: See it work
title: Break a mesh in your browser
text: Kill a relay and watch the traffic find another path. No install, no hardware.
cta: Open the sandbox
href: /sim/sandbox/

# Footer

tag: Secure mesh routing for the edge of the network
github: https://github.com/benj2468/wayfinder
email: info@wayfndr.dev
license: Open source under Apache-2.0
