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
lede: Self-healing, authenticated routing over any radio, cable or tunnel.
primary: Try it in your browser
primary_href: /sim/sandbox/
secondary: View on GitHub
secondary_href: https://github.com/benj2468/wayfinder
caption: A link drops. The traffic flows around it.

# Network

eyebrow: Network
title: No hub. No bottleneck.

## No hub

Every node routes, and re-routes.

## Every link at once

Open link trait for any medium.

## One codebase

The same router on a microcontroller and on a server.

# Security

eyebrow: Security
title: Members Only.

## Signed membership

Network of trusted nodes only.

## Authenticated routing

Forged or replayed routes are dropped.

## Revocation

Cleanse compromised nodes.

# Applications

eyebrow: Applications
title: Your network, not a provider's.

## Robot fleets

Routes re-form as machines move. ROS 2 discovery works across the mesh.

## Remote infrastructure

Telemetry over inexpensive, low-power radios, with no service contract.

## Public safety and defence

No tower, grid or provider required.

# Try

eyebrow: See it work
title: Break a mesh in your browser.
text: Kill a relay and watch the traffic find another path. No install, no hardware.
cta: Open the sandbox
href: /sim/sandbox/

# Footer

tag: Secure mesh routing for the edge of the network.
github: https://github.com/benj2468/wayfinder
email: info@wayfndr.dev
license: Open source under Apache-2.0.
