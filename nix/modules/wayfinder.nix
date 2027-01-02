# NixOS module for running a Wayfinder mesh node (`wayfinder-tap`) as a
# systemd service. Exposed as `nixosModules.default` in the repo's
# `flake.nix`; import it into a `nixosSystem`'s `modules` and set
# `services.wayfinder.enable = true` plus a node in `services.wayfinder.nodes`. See
# `nix/tests/simple.nix` for a complete worked example (also runnable as a
# smoke test: `nix build .#wayfinder-simple`).
#
# `wayfinder-tap`/`wayfinder-tui`/`wayfinder-ctl`/`wayfinder-web` come from this
# same flake's `overlays.default`; pull them in separately if you want the
# packages without the module.
#
# `services.wayfinder.packetCapture` puts `tshark` and `termshark` on the node
# with the repo's own dissector (`libs/wayfinder-shark`) already loaded, so a
# capture decodes as OGMs and TVLVs. On by default; see the option for what it
# costs and for the privilege it deliberately does not grant.
#
# `services.wayfinder.web` runs the browser dashboard. It is independent of
# `services.wayfinder.enable` — it speaks to a node over the management API, so
# it can equally be pointed at a node on another host — but the common case is
# running it beside one, where it reuses that node's identity seed and needs no
# key of its own. Each node and the dashboard run as separate users, so none
# can reach another's files.
#
# `services.wayfinder.ethernetAccess` addresses and serves DHCP on a physical
# NIC the node uses as a `RawL2Egress` local egress (see
# `LocalDistributionMechanism` in `libs/wayfinder/src/config.rs`) — the piece
# of that setup wayfinder itself deliberately does not own, since (unlike a
# TAP device) it does not create or address that interface. Only the
# addressing/DHCP side lives here; `interface` must match the `interface`
# named in that node's `config.local_egress` for the two to describe
# the same NIC.
{
  lib,
  config,
  pkgs,
  ...
}:
with pkgs;
let
  wayfinderCfg = config.services.wayfinder;

  # Which configured egress/link kinds actually need privilege, and which
  # privilege. A node's capabilities follow from what it was asked to carry:
  # a `Tap` egress has the kernel create a device (CAP_NET_ADMIN, plus
  # /dev/net/tun), a raw-L2/raw-IP carrier opens an AF_PACKET/SOCK_RAW socket
  # (CAP_NET_RAW), and everything else — UDP links, LoRa, BLE, and a node with
  # no egress at all — needs neither. Granting them unconditionally would put
  # CAP_NET_RAW on a certificate authority whose only socket is a TCP listener.
  rawNetKinds = [
    "Tap"
    "RawL2Egress"
    "RawL2"
    "RawIp"
  ];
  derivedRawNetworkAccess =
    nodeConfig:
    let
      egressKind = nodeConfig.local_egress.type or null;
      linkKinds = map (link: link.type or "") (nodeConfig.links or [ ]);
      usesKind = kind: egressKind == kind || lib.elem kind linkKinds;
    in
    lib.any usesKind rawNetKinds;
in
{

  imports = [
    ./wayfinder-tailscale.nix
    ./wayfinder-headscale.nix
  ]
  ++
    map
      (
        option:
        lib.mkRemovedOptionModule [ "services" "wayfinder" option ] ''
          Set it on a node, `services.wayfinder.nodes.<name>.${option}`. Call the
          node `wayfinder` to keep the state this machine already has in
          /var/lib/wayfinder; under any other name it starts with a new identity.
        ''
      )
      [
        "config"
        "rawNetworkAccess"
      ];

  options.services.wayfinder = with lib; {
    enable = mkEnableOption "the wayfinder mesh node service";

    openFirewall = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "eth1" ];
      description = ''
        Interface names to open every node's management API port
        (its `config.server.addr`) and dashboard port (`web.listen`) on, via
        `networking.firewall.interfaces.<name>.allowedTCPPorts`. Ports are
        parsed straight out of those two addresses, so name only interfaces
        those services are actually meant to be reachable from — e.g. the
        same physical NIC named in `ethernetAccess.interface`, not a
        mesh-facing link.
      '';
    };

    packetCapture = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Whether to install `tshark` and `termshark` carrying the Wayfinder
        dissector (`libs/wayfinder-shark`), so a capture taken on a node
        decodes as OGMs, TVLVs and cert-control packets rather than as an
        unstructured Ethernet payload.

        On by default because a node is where the frames are, and a mesh
        problem is usually only visible on the wire. Turn it off where the
        ~380MB the two closures add to the system matters more than being able
        to look — a cloud certificate authority, say, whose only socket is a
        TCP listener.

        The two binaries carry the stock names and take precedence over the
        plain `wireshark-cli`/`termshark` packages if a system installs those
        as well, so `tshark` means the one with the dissector either way. The
        rest of the Wireshark CLI suite comes with them — `dumpcap`, which
        tshark spawns for every live capture, plus `editcap`, `capinfos`,
        `mergecap` and the others.

        Reading a capture needs no privilege; taking one live does. This
        module deliberately does not grant it — set
        `programs.wireshark.enable = true` (a setcap `dumpcap` wrapper and a
        `wireshark` group to join) where an operator captures on the node
        itself.
      '';
    };

    nodes = mkOption {
      default = { };
      example = literalExpression ''
        {
          mesh-a.config = {
            local_egress = {
              type = "Tap";
              device_name = "mesh-a";
              ip_address = "10.1.0.1";
            };
            server = {
              type = "Tls";
              addr = "127.0.0.1:7700";
            };
            links = [ { type = "RawL2"; interface = "wlan1"; ethertype = 51966; } ];
          };
        }
      '';
      description = ''
        The mesh nodes on this machine. Each is a separate node with its own
        identity, so one machine can be in several meshes. They run only when
        `enable` is set.

        Node `<name>` is the service `<name>`, runs as the user `<name>`, and
        its state is in `/var/lib/<name>`, which only that user can enter. Renaming a node therefore gives it a new, empty
        directory and so a new identity, unless you move the old one. Do not
        pick the name of another service or user on the machine.

        That directory is mounted over `/var/lib/wayfinder` for the service, so
        paths in `config` are the same whatever the node is called:
        `/var/lib/wayfinder/node.cert` there is `/var/lib/<name>/node.cert` on
        the machine. Tools run outside the service need the second form, such as
        `wayfinder-ctl --identity /var/lib/<name>/identity.seed`.

        Give each node its own TAP device name and management port.

        To route IP between meshes, also set
        `boot.kernel.sysctl."net.ipv4.ip_forward" = 1`. It is not set here
        because it makes the machine forward between all its interfaces, not
        only between the meshes. `nix/tests/mesh-router.nix` is a complete
        example.
      '';
      type = types.attrsOf (
        types.submodule (
          { config, ... }:
          {
            options = {
              rawNetworkAccess = mkOption {
                type = types.bool;
                default = derivedRawNetworkAccess config.config;
                defaultText = literalMD "true when `config` names a `Tap`/`RawL2Egress` egress or a `RawL2`/`RawIp` link";
                description = ''
                  Whether the node service is granted `CAP_NET_RAW`/`CAP_NET_ADMIN` and
                  access to `/dev/net/tun`.

                  Derived from `config` by default — true exactly when a `Tap` or
                  `RawL2Egress` egress, or a `RawL2`/`RawIp` link, is configured. A node
                  carrying only UDP/LoRa/BLE links needs neither capability — including
                  the cloud certificate authority, which has no egress and one `UdpMulti`
                  link over its tunnel — and with this false the unit additionally runs
                  under systemd's filesystem and privilege hardening.

                  Set it explicitly only to override that derivation — e.g. for a carrier
                  added at runtime through `SetConfig` that the startup config does not
                  name. Turning it off for a node that does need it fails at startup, when
                  the device or socket cannot be created.
                '';
              };

              # A freeform attrset rather than a typed submodule because it's just
              # serialized straight to JSON and handed to `wayfinder-tap --config` — the
              # binary owns the schema (see `bins/wayfinder-tap`), not this module.
              config = mkOption {
                type = types.submodule {
                  freeformType = types.attrsOf types.json;
                };
                default = { };
                description = ''
                  `wayfinder-tap` node configuration, serialized to JSON and passed via
                  `--config`. Same schema as the YAML config the binary accepts
                  directly: `local_egress`, `server`, `links`, and optionally
                  `provider`/`require_auth` for mesh
                  segregation (see `libs/wayfinder-auth`).

                  For a segregated mesh (`require_auth = true`), identity/membership
                  certs can be wired in two ways: statically, via an `auth = { seed_path
                  = ...; cert_path = ...; trust_anchor_path = ...; }` block whose files
                  must exist on disk before the node's service starts (provision them
                  with your secrets tooling of choice — this module does not); or at
                  runtime, against the *already-running* node's management API via
                  `wayfinder-ctl auth set --seed <seed> --cert <cert> --trust-anchor
                  <anchor>` (a oneshot service or activation script gated on
                  the node's service being up).

                  A node that also sets `provider` may give `auth` only its `seed_path`:
                  holding the mesh root key, it derives its own certificate and the trust
                  anchor at startup rather than being provisioned copies of what it can
                  compute. Every other node needs both files, since a certificate it
                  issued to itself would attest to nothing.
                '';
              };

              logLevel = mkOption {
                type = types.str;
                default = wayfinderCfg.logLevel;
                defaultText = literalExpression "config.services.wayfinder.logLevel";
                description = "`RUST_LOG` filter for this node.";
              };
            };
          }
        )
      );
    };

    logLevel = mkOption {
      type = types.str;
      default = "info";
      description = "Default `RUST_LOG` filter for the nodes and the dashboard.";
    };

    web = {
      enable = mkEnableOption "the wayfinder web dashboard";

      listen = mkOption {
        type = types.str;
        default =
          if wayfinderCfg.ethernetAccess.enable then
            "${wayfinderCfg.ethernetAccess.address}:8080"
          else
            "127.0.0.1:8080";
        description = ''
          Address to serve the dashboard on.

          Loopback by default, and deliberately so: the dashboard performs no
          authentication of its own, so anyone who can reach this port has
          whatever access `identityPath` carries — including revoking nodes on a
          provider. Reach it remotely with an SSH forward
          (`ssh -L 8080:localhost:8080 host`) rather than by widening this.
        '';
      };

      allowedHosts = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "wayfinder.example.org" ];
        description = ''
          Extra `Host` names the dashboard answers to, beyond the loopback
          names and `listen`'s own address.

          Needed only behind a reverse proxy, since the browser then names the
          proxy rather than this service. Everything else is refused: a page on
          any site can point a DNS name it controls at this address and become
          same-origin with the dashboard, and the `Host` it sends is the one
          part of that it cannot choose.
        '';
      };

      connect = mkOption {
        type = types.str;
        default = "127.0.0.1:7700";
        example = "ca.wayfndr.dev:7700";
        description = ''
          The node's TLS management API endpoint, as `host:port` — a DNS name,
          an IPv4 literal, or a bracketed IPv6 literal. A name is resolved per
          connection attempt rather than once at startup, so a node that moves
          is followed without restarting the dashboard.

          The default matches a local node configured with `server.tls` on its
          default port.
        '';
      };

      provider = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "127.0.0.1:7700";
        description = ''
          TLS address of the certificate authority a viewer signs in to.

          Set, the dashboard runs in **login mode**: it holds no credential of
          its own, and each viewer signs in with a user name, password and
          authenticator code to obtain a short-lived session certificate.
          Nothing but the sign-in page is reachable without one — which is what
          makes an exposed dashboard safe in a way `identityPath` never is,
          where every viewer shares one identity held by the process.

          Often the same node as `connect`, since the accounts live wherever the
          mesh's certificate authority runs, but a dashboard may be pointed at
          any node in the mesh.

          Mutually exclusive with `identityPath`/`cert`: in login mode the
          dashboard is given no credential to hold.
        '';
      };

      providerKey = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          The provider's Ed25519 public key (64 hex chars) to pin. Defaults to
          `nodeKey`, which is correct when the node being viewed is itself the
          certificate authority.

          Not optional in substance: a sign-in sends a password to whatever
          answers at `provider`, so something has to say which host that is
          allowed to be.
        '';
      };

      publicProviderAddress = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "ca.wayfndr.dev:7700";
        description = ''
          Where a *joining node* should reach the certificate authority, when
          that is not the address this dashboard dials it on.

          Display only: it is what the dashboard's "What a node needs to join"
          panel shows somebody enrolling a new device, and nothing connects to
          it. Unset, the dialled address (`provider`) is shown — right when the
          dashboard and the authority are not on the same host, and wrong on
          the deployment this exists for, where a cloud provider's dashboard
          reaches its node over loopback and the join details would otherwise
          read `127.0.0.1:7700` to somebody standing in front of a device on
          the other side of the internet.

          Not derivable, which is why it is asked for. It is not
          `allowedHosts`: on a tunnelled deployment the dashboard's public name
          and the management API's are separate DNS records, because the
          management API cannot pass through an HTTP proxy and the dashboard
          does. And the node itself does not know the address the world reaches
          it at.

          Requires `provider` — in static-credential mode there is no
          certificate authority configured for this to name.
        '';
      };

      identityPath = mkOption {
        type = types.str;
        default =
          let
            names = lib.attrNames wayfinderCfg.nodes;
          in
          if lib.length names == 1 then
            "/var/lib/${lib.head names}/identity.seed"
          else
            throw "services.wayfinder.web.identityPath must be set, because this machine does not have exactly one node";
        defaultText = literalMD "`/var/lib/<name>/identity.seed`, when the machine has exactly one node";
        description = ''
          The Ed25519 seed the dashboard proves possession of in the management
          TLS handshake. Against a local, un-enrolled node this is the node's
          own seed. systemd reads it as root and hands the dashboard a copy
          (`LoadCredential`), so the file need not be readable by the
          dashboard's user.

          On an enrolled mesh, point this at an admin identity and set `cert`.
        '';
      };

      cert = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          Path to the membership certificate binding `identityPath`'s key to an
          admin identity. Leave null to authenticate against an un-enrolled node
          by proving that node's own key.
        '';
      };

      nodeKey = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          The node's Ed25519 public key (64 hex chars) to pin, defeating
          impersonation. Null defaults it to `identityPath`'s own public key,
          which is correct only when reaching a node with its own seed; set it
          explicitly to reach any other node.
        '';
      };

      logLevel = mkOption {
        type = types.str;
        default = wayfinderCfg.logLevel;
        description = "`RUST_LOG` filter for the dashboard service.";
      };
    };

    ethernetAccess = {
      enable = mkEnableOption "static addressing + DHCP on a physical ethernet NIC used as a RawL2Egress local egress";

      interface = mkOption {
        type = types.str;
        example = "eth1";
        description = ''
          The physical NIC to address and serve DHCP on. Must match the
          `interface` named in a node's `config.local_egress` when
          that is set to a `RawL2Egress` mechanism — this module only
          addresses the interface, it does not tell wayfinder to use it.
        '';
      };

      address = mkOption {
        type = types.str;
        default = "10.55.21.1";
        description = "Static IPv4 address this node takes on `interface`.";
      };

      prefixLength = mkOption {
        type = types.ints.between 1 32;
        default = 24;
        description = "Prefix length paired with `address`.";
      };

      dhcpRangeStart = mkOption {
        type = types.str;
        default = "10.55.21.10";
        description = "First address `dnsmasq` may lease on `interface`.";
      };

      dhcpRangeEnd = mkOption {
        type = types.str;
        default = "10.55.21.254";
        description = "Last address `dnsmasq` may lease on `interface`.";
      };

      leaseTime = mkOption {
        type = types.str;
        default = "12h";
        description = "Lease duration passed to `dnsmasq`'s `dhcp-range`.";
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf (wayfinderCfg.openFirewall != [ ]) (
      let
        portOf = addr: lib.toInt (lib.last (lib.splitString ":" addr));
        ports =
          lib.concatMap (
            node: lib.optional (node.config.server.addr or null != null) (portOf node.config.server.addr)
          ) (lib.attrValues wayfinderCfg.nodes)
          ++ lib.optional wayfinderCfg.web.enable (portOf wayfinderCfg.web.listen);
      in
      {
        networking.firewall.interfaces = lib.genAttrs wayfinderCfg.openFirewall (_: {
          allowedTCPPorts = ports;
        });
      }
    ))

    # Each node runs as its own user, named after it, so a compromised node
    # cannot read or write another's identity seed or CA state (wf-vyxw). The
    # shared `wayfinder` group is only what opens `/dev/net/tun`. A node called
    # `wayfinder` is the user every node shared before, so its files stay its
    # own.
    (lib.mkIf wayfinderCfg.enable {
      users.users = lib.mapAttrs (_: _: {
        isSystemUser = true;
        group = "wayfinder";
      }) wayfinderCfg.nodes;
      users.groups.wayfinder = { };
    })

    (lib.mkIf wayfinderCfg.web.enable {
      environment.systemPackages = [ wayfinder-web ];

      assertions = [
        {
          assertion =
            wayfinderCfg.web.provider == null
            || wayfinderCfg.web.providerKey != null
            || wayfinderCfg.web.nodeKey != null;
          message = ''
            services.wayfinder.web.provider is set but neither providerKey nor
            nodeKey is: a sign-in sends a password to whatever answers at that
            address, so one of them has to say which host it is allowed to be.
          '';
        }
        {
          assertion = wayfinderCfg.web.publicProviderAddress == null || wayfinderCfg.web.provider != null;
          message = ''
            services.wayfinder.web.publicProviderAddress needs .provider: it
            names where a joining node reaches the certificate authority, and
            without login mode there is no authority configured for it to be a
            public address *of*. The binary refuses the pair for the same
            reason.
          '';
        }
        {
          assertion = wayfinderCfg.web.provider == null || wayfinderCfg.web.cert == null;
          message = ''
            services.wayfinder.web.provider (login mode) and .cert (the static
            credential) are mutually exclusive — the dashboard either holds one
            identity for every viewer or holds none and makes each viewer sign
            in. wayfinder-web refuses both together.
          '';
        }
      ];

      systemd.services.wayfinder-web = {
        enable = true;
        description = "Wayfinder web dashboard";

        serviceConfig = {
          # The two credential shapes are mutually exclusive, and the binary
          # rejects them together (`--provider` conflicts with `--identity`
          # and `--cert`). Login mode is given no credential at all: each
          # viewer signs in for their own.
          ExecStart =
            "${wayfinder-web}/bin/wayfinder-web"
            + " --listen ${wayfinderCfg.web.listen}"
            + lib.concatMapStrings (host: " --allowed-host ${host}") wayfinderCfg.web.allowedHosts
            + " --connect ${wayfinderCfg.web.connect}"
            + (
              if wayfinderCfg.web.provider != null then
                " --provider ${wayfinderCfg.web.provider}"
                + lib.optionalString (
                  wayfinderCfg.web.providerKey != null
                ) " --provider-key ${wayfinderCfg.web.providerKey}"
                + lib.optionalString (
                  wayfinderCfg.web.publicProviderAddress != null
                ) " --public-provider-address ${wayfinderCfg.web.publicProviderAddress}"
              else
                " --identity %d/identity" + lib.optionalString (wayfinderCfg.web.cert != null) " --cert %d/cert"
            )
            + lib.optionalString (wayfinderCfg.web.nodeKey != null) " --node-key ${wayfinderCfg.web.nodeKey}";

          Restart = "always";
          RestartSec = "5s";

          # A uid of its own, which owns no node's files: an exposed dashboard
          # that is compromised must not read a node's seed or, on a CA, the
          # mesh root (wf-vyxw). DynamicUser also brings ProtectSystem=strict,
          # ProtectHome, PrivateTmp and NoNewPrivileges. The static credential
          # is handed over by systemd (as root) instead, into `%d`.
          DynamicUser = true;
          LoadCredential = lib.optionals (wayfinderCfg.web.provider == null) (
            [ "identity:${wayfinderCfg.web.identityPath}" ]
            ++ lib.optional (wayfinderCfg.web.cert != null) "cert:${wayfinderCfg.web.cert}"
          );
          # `""`, not `[ ]`: see the node's unit below.
          CapabilityBoundingSet = "";
          AmbientCapabilities = "";
          PrivateDevices = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          RestrictNamespaces = true;
          LockPersonality = true;

          Environment = [ "RUST_LOG=${wayfinderCfg.web.logLevel}" ];
        };

        # Ordered after the nodes when any run here, so the first poll has
        # something to reach. Only `after`, not `requires`: the dashboard
        # reconnects on its own, and a node restart should not take the
        # dashboard down with it.
        after = [
          "network-online.target"
        ]
        ++ lib.optionals wayfinderCfg.enable (
          map (name: "${name}.service") (lib.attrNames wayfinderCfg.nodes)
        );
        wants = [ "network-online.target" ];

        wantedBy = [ "multi-user.target" ];
      };
    })

    (lib.mkIf wayfinderCfg.enable {
      environment.systemPackages = [
        wayfinder-tui
        wayfinder-ctl
      ]
      ++ lib.optionals wayfinderCfg.packetCapture [
        wayfinder-tshark
        wayfinder-termshark
      ];

      # Only a node that creates a kernel TAP needs the character device to be
      # reachable by the `wayfinder` user; a CA (or a UDP/LoRa/BLE node) never
      # opens it, and widening a device node for a service that does not use it
      # is exactly the kind of grant that outlives its reason.
      services.udev.extraRules =
        lib.mkIf (lib.any (node: node.rawNetworkAccess) (lib.attrValues wayfinderCfg.nodes))
          ''
            KERNEL=="tun", GROUP="wayfinder", MODE="0660", OPTIONS+="static_node=net/tun"
          '';

      # A wayfinder node makes credential decisions against the wall clock —
      # certificate validity windows, invitation expiry, lockouts, revocation
      # enforcement, TOTP steps — and refuses all of them while the clock is
      # undisciplined (`require_time_sync`, on by default). So the node needs a
      # time daemon, and it needs one that behaves on the deployments this
      # module targets.
      #
      # chrony rather than NixOS's default systemd-timesyncd because the node
      # reads the kernel's `maxerror` as a real error bound (see
      # `clock_trust.rs`). chronyd writes its measured root dispersion there;
      # systemd-timesyncd writes zero on every successful sync and tracks no
      # dispersion at all, so under it `max_clock_error_us` would degrade into a
      # stopwatch on time-since-last-poll rather than a bound on error. chrony
      # also keeps disciplining across a network partition rather than giving
      # up, which is the ordinary condition of a mesh node.
      #
      # `mkDefault` so an operator who has their own time setup (a GPS-backed
      # local stratum-1, say, which a genuinely offline mesh would need) can
      # replace it without fighting the module.
      services.chrony.enable = lib.mkDefault true;
      services.timesyncd.enable = lib.mkDefault false;

      # And chrony has to be told to publish that verdict. `chronyd` only calls
      # `adjtimex` to *clear* the kernel's `STA_UNSYNC` bit when `rtcsync` is
      # configured — the directive is named for the RTC, but clearing the bit
      # is what enables the kernel's 11-minute mode, so chrony does it only
      # here. Without it a perfectly disciplined node still answers
      # `ntp_adjtime` with `TIME_ERROR`/`STA_UNSYNC`, and that status word is
      # the *only* thing `clock_trust.rs` reads.
      #
      # The failure this prevents is silent from every side that an operator
      # would think to look at: `chronyc tracking` reports `Leap status:
      # Normal`, locked to a stratum-2 source, system time tens of microseconds
      # out — while the node logs `state="unsynchronized"` once at startup and
      # then refuses every issuing path for the rest of its life. That is
      # exactly what `nix/machines/wayfinder-ca` was doing: a certificate
      # authority that routed fine and could not sign.
      #
      # `enableRTCTrimming` is nixpkgs' default and renders `rtcfile` +
      # `rtcautotrim`, which chrony refuses to run alongside `rtcsync` (there
      # is an assertion in the chrony module to that effect), so it has to go
      # off for this. What that gives up is chrony's own measurement of RTC
      # drift, which buys a sub-second-accurate clock at boot on a device that
      # spends time powered off; what replaces it is the kernel's 11-minute
      # copy, good to about a second. The trade is the right way round here —
      # every window this node decides is measured in hours, and a node that
      # has not yet reached a time source refuses those decisions regardless of
      # how good its RTC was.
      services.chrony.enableRTCTrimming = lib.mkDefault false;
      services.chrony.extraConfig = "rtcsync";

      systemd.tmpfiles.settings = {
        "10-wayfinder" = lib.mapAttrs' (
          name: _:
          lib.nameValuePair "/var/lib/${name}" {
            d = {
              mode = "0700";
              user = name;
              group = "wayfinder";
            };
            # Hands state written under the old shared user to the node's own.
            Z = {
              user = name;
              group = "wayfinder";
            };
          }
        ) wayfinderCfg.nodes;
      };

      systemd.services = lib.mapAttrs (name: node: {
        enable = true;
        description = "Wayfinder mesh node (${name})";

        serviceConfig = {
          Type = "notify";
          ExecStart = "${wayfinder-tap}/bin/wayfinder-tap --config ${writeText "wayfinder-config.json" (builtins.toJSON node.config)}";

          Restart = "always";
          RestartSec = "5s";

          User = name;
          Group = "wayfinder";

          Environment = [
            "RUST_LOG=${node.logLevel}"
          ];
        }
        // (
          if node.rawNetworkAccess then
            {
              CapabilityBoundingSet = [
                "CAP_NET_RAW"
                "CAP_NET_ADMIN"
              ];
              AmbientCapabilities = [
                "CAP_NET_RAW"
                "CAP_NET_ADMIN"
              ];
            }
          else
            {
              # A node with no privileged carrier holds one socket: the
              # management-API TCP listener, which binds 7700 as an ordinary
              # user. So the capability set is empty rather than merely
              # narrowed — and once it is, the rest of systemd's sandbox costs
              # nothing to switch on. This is the posture a cloud-hosted
              # certificate authority runs in: it is reachable from the public
              # internet, holds the mesh root key, and has no reason to be able
              # to touch a network device or write anywhere but its own
              # StateDirectory.
              #
              # `""`, not `[ ]`. NixOS renders a list as one `Name=element`
              # line per element, so an empty list emits **no line at all** and
              # the unit silently keeps systemd's default bounding set — every
              # capability. The empty string emits `CapabilityBoundingSet=`,
              # which is what systemd documents as "reset to the empty
              # capability set". The difference is invisible in the Nix source
              # and total at runtime, which is why `nix/tests/ca-provider.nix`
              # asserts on `CapBnd` in /proc rather than on the option value.
              CapabilityBoundingSet = "";
              AmbientCapabilities = "";
              NoNewPrivileges = true;
              PrivateDevices = true;
              PrivateTmp = true;
              ProtectSystem = "strict";
              ProtectHome = true;
              ProtectKernelTunables = true;
              ProtectKernelModules = true;
              ProtectControlGroups = true;
              RestrictNamespaces = true;
              RestrictRealtime = true;
              RestrictSUIDSGID = true;
              LockPersonality = true;
              MemoryDenyWriteExecute = true;
              SystemCallArchitectures = "native";
              SystemCallFilter = [
                "@system-service"
                "~@privileged"
                "~@resources"
                # `adjtimex` is how the node asks whether its clock is
                # disciplined (see `clock_trust.rs`). It lives in `@clock`,
                # which `@system-service` does not include and `~@privileged`
                # subtracts again -- so without this the very first call, in
                # `Driver::new`, is answered with SIGSYS and the node
                # crash-loops on `Restart = "always"` with no log line
                # mentioning clocks. Re-added by name rather than by unmasking
                # `@clock` wholesale, because the node only ever *reads* the
                # status word: `clock_settime`/`settimeofday` stay denied, so
                # this cannot become a node that disciplines the host clock.
                "adjtimex"
                "clock_adjtime"
                "clock_adjtime64"
              ];
              # `ProtectSystem = "strict"` makes the whole filesystem
              # read-only, so the two places the node legitimately writes have
              # to be named: its own generated state (identity seed, MAC, CA
              # snapshot) and nothing else. The secrets it *reads* — a mesh
              # root seed, a membership cert — stay readable, since strict only
              # blocks writes.
              ReadWritePaths = [ "/var/lib/wayfinder" ];
            }
        )
        # The binary's default paths are all under `/var/lib/wayfinder`, the
        # identity seed included. Mounting each node's own directory there keeps
        # it off another node's identity, whatever its config leaves out.
        // lib.optionalAttrs (name != "wayfinder") {
          BindPaths = [ "/var/lib/${name}:/var/lib/wayfinder" ];
        };

        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];

        wantedBy = [ "multi-user.target" ];
      }) wayfinderCfg.nodes;
    })

    (lib.mkIf wayfinderCfg.ethernetAccess.enable {
      networking.interfaces.${wayfinderCfg.ethernetAccess.interface}.ipv4.addresses = [
        {
          address = wayfinderCfg.ethernetAccess.address;
          prefixLength = wayfinderCfg.ethernetAccess.prefixLength;
        }
      ];

      # `interface` + `bind-interfaces` restricts which NIC dnsmasq listens
      # for DHCP/DNS on at all — it must never answer on the mesh-facing
      # links or the loopback dashboard port. `dhcp-range` takes no interface
      # field of its own; dnsmasq matches a range to an interface by matching
      # the range's subnet against that interface's configured address,
      # which is exactly the `address`/`prefixLength` pair set above.
      services.dnsmasq = {
        enable = true;
        settings = {
          interface = [ wayfinderCfg.ethernetAccess.interface ];
          bind-interfaces = true;
          dhcp-range = [
            "${wayfinderCfg.ethernetAccess.dhcpRangeStart},${wayfinderCfg.ethernetAccess.dhcpRangeEnd},${wayfinderCfg.ethernetAccess.leaseTime}"
          ];
        };
      };

      # The default firewall drops non-unicast traffic on every interface —
      # DHCP only works at all because a client's initial `DHCPDISCOVER` is a
      # broadcast, so without this dnsmasq never sees it and the client falls
      # back to a self-assigned link-local address instead. Scoped to
      # `interface` alone, matching dnsmasq's own `bind-interfaces` boundary
      # above — this must not open DHCP/DNS on the mesh-facing links.
      networking.firewall.interfaces.${wayfinderCfg.ethernetAccess.interface} = {
        allowedUDPPorts = [
          53 # dnsmasq DNS
          67 # dnsmasq DHCP
        ];
        allowedTCPPorts = [ 53 ]; # dnsmasq DNS (large responses)
      };
    })
  ];
}
