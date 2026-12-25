# Wiremap

Drop a packet capture in, or record one, and get a map of the network it describes:
every device found, what each one is, who it talked to, and the path its traffic took.

Everything runs and stays on your own machine. No capture, address or name is sent
anywhere — there is no account, no server and no telemetry.

![The map, built from the synthetic test captures](docs/screenshot-map.png)

A desktop app for macOS, built on [Wireshark](https://www.wireshark.org/)'s `tshark` for
dissection, a Rust engine for the model, and a canvas interface for the map. It also runs
as a single binary that serves the same interface to a browser on your own machine.

**Status:** everything described below works and is tested; see [Tests](#tests). It is
built and tested on macOS (Apple Silicon) and on Linux (Debian 12, arm64), with the same
341 engine tests passing on both. The desktop window is macOS-only so far: on Linux it
runs as a single binary serving the same interface to a browser — see
[Running it on Linux](#running-it-on-linux).

## What it does

- **Drop a pcap** (`.pcap`, `.pcapng`) anywhere in the window and the map builds itself.
- **Capture live** from an interface on this Mac and watch the map fill in as packets arrive.
- **Assets**: every device found, with its MAC, addresses, vendor, names (and which protocol
  supplied each name), roles, listening ports, hop distance and operating-system hint.
- **Paths**: links are drawn through the router the traffic actually went through, and the
  animated dots travel the way the data did, in proportion to how much went each way.
- **Parts of the network**: the map is organised into the parts it found — a home or small
  office network, a separated guest network, a group of appliances, a DMZ, a tunnel, the
  routers at the edge — and out on the internet, each operator grouped under the country it
  is in. Every part says what it was inferred from, and clicking one filters the whole
  interface to it.
- **Protocols**: the protocols seen are grouped the way they are asked about — "TLS / SSL",
  "DNS", "Mail (SMTP / IMAP / POP)", "SMB (file sharing)", "Remote desktop", "VPN and
  tunnels" and so on. Click a group and the packet list, flows and map all narrow to it.
  Each group carries the display filter that defines it, so the interface and the engine ask
  tshark the same question; the group named "Not identified" is the negation of all the
  others, so nothing is quietly dropped.
- **Packet inspector**: the packet list for whatever is selected, with Wireshark's own field
  tree for any packet you open, the raw bytes on request, and a free display-filter box. A
  captured credential is withheld from a packet's fields until you tick Reveal, and a packet
  whose bytes hold that same secret withholds its hex dump too, rather than printing in one
  pane what it hid in another. If the current capture holds nothing for the filter, the
  inspector moves to one that does and says which, or lists the captures that match when
  more than one does.
- **Objects**: files carried in the clear are carved back out — HTTP, FTP, TFTP, SMB and
  email bodies — grouped by direction with **Left the network** first, each with its size,
  type, SHA-256, the frame it started in, and a download link. A file inside TLS or SSH is
  invisible here, which the empty result says rather than implying there was none. These are
  the bytes as they crossed the wire: an uploaded form or a file that itself contains a
  password contains it here too, because that is the object that was sent. See
  [Captured secrets](#captured-secrets).
![Files carved back out of the capture, newest-largest first](docs/screenshot-objects.png)

- **Domains**: an external address is shown with the name it was seen under (from DNS
  answers, TLS SNI or the HTTP Host header), so a conversation reads as `wikipedia.org`
  rather than as an address to look up yourself.
- **Timeline**: protocol swimlanes across the capture; brush a window to filter everything,
  or press Replay to walk the map through time. Click a lane's legend entry to open that
  protocol group's packets.
- **Findings**: address conflicts, a second DHCP server, cleartext credentials, default SNMP
  community strings, cleartext admin protocols, DNS failures, refused and unanswered
  connections — each with the frame numbers that prove it.
- **Sessions**: each piece of work is a session holding its own sources. Create one and
  capture into it, create another and drop a file in. Drag a session by its handle to put
  the list in an order of your own, which is remembered; a session made later still
  appears at the top, where a new one is looked for. Wiremap scores how much two sessions
  overlap, which is what a "these look like the same network" suggestion needs.
- **A window you can arrange**: drag the dividers to decide how much room the map, the
  details panel, the traffic strip and the tables each get. The sizes are kept per session,
  beside the device positions, because what you want depends on what you are looking at:
  reading a list of carved files wants a tall table, following a path wants the map. The
  dividers work from the keyboard too — arrow keys move one, Enter puts it back — and a
  double-click resets one. The map is rebuilt when the dragging stops rather than on every
  pixel, since working out a layout for a large capture takes long enough that doing it
  continuously would lock the window up. The map keeps a floor under it that nothing can
  take: drag every divider as far as it goes, or open a layout saved on a much larger
  screen, and the other areas give way instead — a map with no room is a map that stops
  drawing itself.
- **Device configurations**: drop in a router, switch or firewall configuration and its
  devices, VLANs and subnets join the map — even with no capture at all. Cisco IOS /
  IOS-XE / NX-OS, OPNsense and pfSense, MikroTik RouterOS, Junos, ArubaOS-Switch and
  AOS-CX, and UniFi are read. Findings then cover the configuration too: Telnet left on,
  reversible password storage, default SNMP communities, permit-any-any rules, trunks
  carrying every VLAN, an address configured on two devices, and traffic in a subnet no
  configuration defines.
- **Device kinds**: each asset is classified — switch, router, server, laptop, phone,
  printer, camera, network storage and so on — and drawn with its own icon. Every
  classification says what it was based on, so a wrong icon is correctable rather than
  mysterious.
- **Exports**: the map as a picture, inventory, internet hosts, flows and findings as CSV,
  the whole model as JSON, and the packets behind any device carved out as a smaller
  capture file.

![One packet in full, with its credential withheld until asked for](docs/screenshot-packets.png)

## Requirements

[Wireshark](https://www.wireshark.org/download.html) — Wiremap dissects packets with its
`tshark`, which is why it understands as many protocols as Wireshark does.

For live capture, `dumpcap` needs permission to open an interface: on macOS your user must
be in the `access_bpf` group, which Wireshark's installer offers to set up, and on Linux see
[below](#running-it-on-linux). Reading capture files needs neither. `wiremap-engine doctor`
reports what it found and whether capture will work.

Wireshark 4.0 and newer are supported. Several tshark field names changed in 4.2, which
Wiremap works around; Debian 12 ships 4.0, so this is not a hypothetical.

### Why Wireshark is not bundled

It would be legal to ship it — Wireshark is GPL-2.0-or-later, Wiremap runs `tshark` as a
separate process rather than linking it, and the source would have to travel with any
binary that carried it. The reason not to is maintenance, and it is not a small one.

Wiremap's whole job is feeding capture files it did not write into Wireshark's dissectors,
and those dissectors are where Wireshark's security advisories land. Installed separately,
your `tshark` is patched by Wireshark on Wireshark's schedule. Bundled, it is frozen at
whatever version this project last shipped, and keeping thousands of dissectors current
against hostile input becomes this project's job rather than theirs. That is the wrong
place for it.

The rest is practical: `tshark` is under a megabyte but the libraries it needs are a few
hundred, every bundled binary needs signing and notarising on macOS, and `dumpcap` needs
capture privileges that Wireshark's own installer is the thing that grants.

## Running it

The interface is compiled into the binary, so build it once first — see
[Building it yourself](#building-it-yourself). Then, as a desktop app:

```sh
cargo run -p wiremap-app          # run it
cargo tauri build                 # build Wiremap.app and a .dmg
```

`cargo tauri` is a separate command: `cargo install tauri-cli --version '^2' --locked`.
Running it is not.

The bundled app is at `target/release/bundle/macos/Wiremap.app`. It opens `.pcap` and
`.pcapng` files from Finder, and a capture dropped on its window is read from where it
already is rather than copied through the browser.

Or as a single binary with the interface built in, which prints a URL with a one-time
token for you to open:

```sh
cargo build --release -p wiremap-engine --features embed-ui
./target/release/wiremap-engine serve
```

To work on the interface, run the two halves separately instead — see
[Building it yourself](#building-it-yourself).

### Running it on Linux

There is no desktop window on Linux yet — the Tauri shell needs webkit2gtk and has not been
built or tried there. Everything else works and is tested: reading captures and device
configurations, the map, the packet inspector, carving files out, exports and live capture.
It runs as one binary that serves the interface to your browser.

```sh
sudo apt install tshark                              # Debian/Ubuntu
cd ui && npm install && npm run build && cd ..
cargo build --release -p wiremap-engine --features embed-ui
./target/release/wiremap-engine serve
```

For live capture, let non-root users capture and add yourself to the group it creates:

```sh
sudo dpkg-reconfigure wireshark-common   # answer yes
sudo usermod -aG wireshark "$USER"       # log out and back in
```

Sessions are kept in `$XDG_DATA_HOME/wiremap`, or `~/.local/share/wiremap` when that is
unset — point `WIREMAP_DATA_DIR` somewhere else to put them on another volume.

By default it listens on 127.0.0.1 and nothing else, and the way in is a token minted at
start-up and printed in the address. That is right for the machine you are sitting at, and
the simplest way to use it from elsewhere is to leave it that way and forward the port:

```sh
ssh -L 8800:127.0.0.1:8800 you@the-box     # from your own machine
# then, on that box: wiremap-engine serve --port 8800
# and open the URL it prints, token and all, in your own browser
```

### Reaching it over a network

To have it listen on a network address instead, it needs TLS and a password, and it will
not start without both:

```sh
wiremap-engine set-password --username you      # typed, not shown; only a hash is kept
wiremap-engine gen-cert --host wiremap.example  # or bring your own certificate
wiremap-engine serve --bind 0.0.0.0 --port 8800 \
  --tls-cert wiremap.crt --tls-key wiremap.key
```

Leave out the certificate and it refuses to start, naming the SSH tunnel above as the
alternative. Leave out the password and it refuses too, rather than opening a port onto
your captures. Where a password is required the start-up token stops working altogether,
so there is no second way in for whoever can read the terminal or the service log.

What that gets you: the password is hashed with Argon2id and only the hash is written, in
a file readable by its owner alone. Signing in sets a session cookie that is `HttpOnly`,
`Secure` and `SameSite=Strict`, and sessions are held by the engine, so signing out ends
one immediately rather than hoping a cookie expires. Requests that change something are
checked against the page they came from. Repeated failures from one address are made to
wait, doubling up to fifteen minutes, counted per address so one person getting it wrong
does not lock anyone else out.

`gen-cert` writes a certificate that vouches for itself: it makes the connection private,
but nothing proves the far end is yours, so browsers warn every time. If the machine is
already behind a reverse proxy that has a real certificate — Caddy, nginx, Traefik — the
better arrangement is to leave Wiremap on the loopback address and let the proxy terminate
TLS and do the signing in. Use `--require-login` to ask for a password on the loopback
address as well, which is worth doing on a machine other people have accounts on.

### Behind a reverse proxy

Wiremap checks that a request which changes something came from its own page, by comparing
where the page says it came from against the name the request was addressed to. A proxy
that passes its own address along instead of the one in the browser's address bar breaks
that comparison, and **every write is then refused with a 403** while reading carries on
working — a confusing thing to run into, because the interface loads and then quietly
declines to do anything. nginx out of the box behaves exactly that way. Here is a
configuration that does not.

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }

server {
  listen 443 ssl;
  server_name wiremap.example.com;
  ssl_certificate     /etc/letsencrypt/live/wiremap.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/wiremap.example.com/privkey.pem;

  location / {
    proxy_pass http://127.0.0.1:8787;

    proxy_set_header Host $http_host;            # without this every write gets a 403
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    proxy_http_version 1.1;                      # the live updates are a websocket
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;

    proxy_read_timeout 1h;                       # a capture can be quiet for a while
  }
}
```

`proxy_set_header Host $http_host` is the line to get right. Left out, nginx sends the
address it is proxying to rather than the name the browser used, and every write is
refused. `$http_host` and not `$host`, because `$host` drops the port: on a proxy
listening anywhere other than 443 the browser says `wiremap.example.com:8443` and `$host`
says `wiremap.example.com`, which is a different name and refused just the same.
`$http_host` is the header exactly as it arrived.

Behind the proxy, run the engine as `serve --port 8787 --require-login` — no `--bind` and
no certificate of its own, so that only the proxy can reach it. Name the port: left out,
the engine takes any free one and the proxy has nothing to point at.

Caddy needs none of the above. This was enough, with no header lines at all:

```caddy
wiremap.example.com {
  reverse_proxy 127.0.0.1:8787
}
```

What was actually run, in a container: through both proxies, writes accepted, the
live-update socket upgraded (101), and that socket refused when not signed in (401).
Through nginx additionally, a guesser sending a different `X-Forwarded-For` on every
attempt is still made to wait, and writes work over HTTP/2 as well as HTTP/1.1. The socket
over HTTP/2 was not tested, because the tool used cannot ask for an upgrade that way at
all — browsers open the socket over HTTP/1.1 — so that is a gap in the test rather than a
known fault.

`X-Forwarded-For` is read only from a connection that came from the same machine, which is
where the proxy is, and only the last address in it is believed: a proxy appends what it
saw to whatever the visitor sent, so the visitor's own text comes first and is ignored.
Without that, varying one header would buy unlimited password attempts.

The session cookie is marked `Secure` whether or not the engine itself is speaking TLS,
because narrowing that would be a strange thing to do for safety's sake. Browsers count
`127.0.0.1` as a trustworthy address and keep such a cookie from it regardless, so
`--require-login` works on plain loopback in the browsers that do keep such a cookie from
it, which is checked on every change: Chromium does, and so does WebKit on macOS. **WebKit
on Linux does not** — it drops the cookie, and signing in simply returns you to the form.
That is a browser's choice to make and not something the engine can talk it out of, so if
you are signing in from one of those, put the engine behind TLS, with `gen-cert` or a
proxy. Signing in over TLS is checked in every browser.

A deployment usually has no terminal to type a password into. `set-password` reads it from
standard input when there is none, so it can be set from a script without ever appearing in
an argument, where `ps` would show it to everyone on the machine:

```sh
printf '%s' "$WIREMAP_PASSWORD" | wiremap-engine set-password --username you
```

### Other commands

```sh
wiremap-engine doctor                  # what was found, and whether capture will work
wiremap-engine interfaces              # capture interfaces
wiremap-engine ingest <file.pcap>      # read a capture and print its model
wiremap-engine gen-fixtures fixtures   # write the synthetic test captures
```

## How it is put together

```
engine/     Rust. Dissection via tshark, identity resolution, flows, timeline, flag rules,
            session storage, and a loopback-only HTTP/WebSocket API.
ui/         React + TypeScript. The map is drawn on a canvas; layout is a tiered force
            simulation so the picture reads left-to-right: this network, routers, internet.
fixtures/   Synthetic captures, built byte by byte, with known contents. Written by
            `gen-fixtures` and by the tests; no capture file is kept in the repository.
```

Two decisions worth knowing about:

**Identity is resolved once, at the end.** The pass over the packets only collects evidence —
which MAC was seen with which address, what ARP claimed, which MAC a frame was handed to.
Whether a MAC is a router, and therefore whether an address belongs to it or merely passes
through it, cannot be judged from one packet. Deciding at the end means the capture is read
exactly once, and a gateway is never credited with the addresses it forwards for.

**tshark runs under Wiremap's own configuration.** Your Wireshark profile can disable
dissectors and change name resolution; on the machine this was built on, a populated
`disabled_protos` made tshark decode nothing at all. Wiremap writes its own profile and
points tshark at it, so results do not depend on local settings, and no captured address is
ever looked up over the network.

## Captured secrets

Wiremap finds credentials sent in the clear, and **never stores them in the model**. A
finding keeps the protocol, the account name, the secret's length and the frame it was in —
not the secret. "Reveal" reads that one frame back out of the capture file you already have.
The same applies to a packet's field tree, to the summaries in the packet list, and to the
hex dump, which is withheld for a packet whose bytes hold a secret the tree is hiding.

**Carved objects are the exception, and it is not one Wiremap can remove.** An object is
the bytes that crossed the wire. If a login form was posted over plain HTTP, the password is
*in* that object, and carving uploads is the point of the feature — it is how you see what
left the network. Those files are written under the session directory and served by the
download link without a reveal step. Their names and descriptions are masked, because those
are text Wiremap chose to show; the file contents are not, because they are the evidence.
Treat a session directory as you would the capture it came from.

Wiremap's own password, when it has one, is treated the same way: typed without being
shown or read from standard input, hashed with Argon2id, and never written down, logged or
passed as an argument — see [Reaching it over a network](#reaching-it-over-a-network).

The same goes for configuration files, which are full of credentials. Passwords, hashes,
SNMP communities, pre-shared keys and API tokens are removed as the file is read, before
anything reaches the model. What is kept is that a secret exists, how it is stored, and
whether it is one of the published defaults. A test asserts that no fake credential in the
fixtures survives into the model or into the file cached on disk.

## Country and network owner

Optional, and off until you install it:

```sh
scripts/fetch-geo-db.sh
```

That downloads the free DB-IP Lite databases so internet hosts show their country and
network operator. Lookups are local either way — the reason for a database rather than a
service is that no address from your captures is ever sent anywhere. DB-IP Lite is
CC BY 4.0 and Wiremap shows the required attribution wherever the data appears.

With it installed, the internet side of the map is also grouped geographically: a box per
region, and inside it a box per network operator. Without it, external hosts group by
address prefix and domain instead, each operator its own box with no country above it. The
map's node budget holds either way: a tail of one-device groups is folded together rather
than left to fill the canvas, which is what happened before this was tested without the
database installed.

## What a map can and cannot show

A map is only as complete as its capture point. Recorded on a Mac's own Wi-Fi, you see that
machine's traffic plus whatever is broadcast — not the conversations between other devices.
To map a whole network, capture at a mirror port or on the router and drop that file in.

Hop counts and operating-system hints are read from TTLs, and paths between networks are
inferred from the next hop each frame was handed to. They are good evidence, not measurements.

## Large captures

A capture of a busy network produces more than a browser can usefully draw, so the
interface shows a reduced view and says so rather than implying it has everything:

- The map keeps the busiest devices in each group and replaces the rest with one node
  labelled "N more in …", which opens out when clicked. The tables still list every device.
- How many nodes are drawn is worked out from the size of the window, so a bigger screen
  really does show more; Grouped / More / Everything raises that budget by hand, and
  whenever the map is reduced the current figure ("61 · 15/group") is on screen rather than
  implied. At Everything nothing is held back, so the figure goes away.
- Groups are laid out as nested boxes sized in proportion to what they hold, so the parts
  of the network stay readable instead of overlapping into confetti.
- The flows table loads the largest conversations and reports the full count.
- Tables draw a few hundred rows at a time, while sorting and searching run over all of
  them.

Measured on an M2 Pro with a synthetic 1M-packet, 80 MB capture (5,200 hosts, 40,401
flows), generated with `wiremap-engine gen-stress`:

| | |
|---|---|
| Ingest, first read | 23 s, 660 MB peak |
| Reopening the session | under 0.1 s (the model is cached) |
| Map on screen | 0.3 s |
| Search keystroke | ~130 ms |
| Flows table | ~0.8 s |

Those rows were measured before the map's layout was rewritten. On the same capture, at
2560×1440, the nested layout measured this on 2026-12-10 — a six-character search, timed
three rounds interleaved across the three settings in one page, since comparing separate
runs compares the machine's mood rather than the code:

| Show | Devices drawn | Time to switch | Typing a 6-character search |
|---|---|---|---|
| Grouped | 124, up to 31 per group | — (first map on screen 0.5 s) | 70–97 ms |
| More | 372, up to 93 per group | 0.4 s | 523–555 ms |
| Everything | all 5,200 | 5.5 s | 4.7–7.8 s |

That last column is six keystrokes, not one, so it is not a like-for-like comparison with
the 130 ms row above: per key it works out at roughly 12–16 ms, 90 ms and about a second.
"Everything" does what it says on a capture this size, and at about a second per key it is
slow, which the control's own tooltip warns about. Grouped on a large screen is the setting
that stays fluid, and it is the default. No exception was raised at any setting.

Keeping each cluster inside its own box is a hard bound applied after every tick of the
force simulation, not a stronger pull towards the middle. A pull alone looked right on a
small capture and failed on this one: charge and collision pushed the busiest clusters
straight through their neighbours, and the local subnet ended up drawn on top of the
internet.

## Reading files you did not write

A configuration file is untrusted input: it may be malformed, enormous, or crafted. Two
properties are enforced and tested:

- **No credential is stored.** Passwords, hashes, SNMP communities, pre-shared keys and
  tokens are removed as each line is read, before anything reaches the model. Kept are
  that a secret exists, how it is stored, and whether it is a published default.
- **Work is bounded by the output, not the input.** Every loop driven by file contents is
  capped, and whatever is refused is counted into `unparsed_lines` so a partly-read file
  is never reported as a complete one.

An independent review of the six parsers found five places where a file under a megabyte
expanded into gigabytes, a redaction flaw that let a password through on a line holding
more than one `key=value`, and two rules that raised false security findings. All are
fixed, with a regression test each.

## Building it yourself

```sh
git clone https://github.com/hrossoo/wiremap.git
cd wiremap
cd ui && npm install && npm run build && cd ..   # the interface
cargo run -p wiremap-app                         # the desktop app
```

The interface is compiled into the binary, so it has to be built first; the engine's build
script stops with that instruction if you forget. Once `ui/dist` exists, later `cargo run`s
pick it up on their own, and only a change to the interface needs the `npm run build` again.

To work on the interface without rebuilding the binary each time, run the engine and Vite
side by side instead:

```sh
cargo run -p wiremap-engine -- serve --port 8787   # the engine on the port Vite expects
cd ui && npm run dev                               # Vite, which proxies /api to it
```

The engine prints an address at start-up carrying a token it minted for that run. Take the
token from it and open `http://localhost:5173/?token=<token>`; the page keeps it for the
rest of the session, so the address bar is clean after the first load. If something else
already holds port 8787, run the engine wherever you like and point Vite at it with
`WIREMAP_ENGINE=http://127.0.0.1:<port> npm run dev`.

The toolchains are Rust (stable) and Node 18, 20 or 22 and up, which is what Vite 6 asks
for. Wireshark must be installed — see [Requirements](#requirements).

No capture files are kept in this repository. The test fixtures are written byte by byte in
code (`wiremap-engine gen-fixtures`, or automatically by the tests), so there is no real
traffic here to leak and the tests need no download.

## Tests

```sh
cargo test --manifest-path engine/Cargo.toml   # the engine: 341 tests
cd ui && npm install && npm test               # the interface: 65 tests
cd ui && npm run e2e                           # in a browser: 7 tests, Chromium and WebKit
```

Neither of the first two needs the interface to have been built: `ui/dist` is only read by a
build that carries the interface inside the binary. The browser tests do need it, because
what they drive is the finished binary serving a real browser:

```sh
cd ui && npm run build
cargo build -p wiremap-engine --features embed-ui
cd ui && npx playwright install chromium webkit && npm run e2e
```

All three suites run on every push and pull request; see `.github/workflows/ci.yml`. The
engine is tested against two versions of Wireshark, because tshark renamed fields at 4.2 and
a capture that cannot be dissected reads as a capture with nothing in it — a failure that is
silent by nature and that once reached Linux unnoticed.

The fixtures are synthesised rather than captured, so tests assert exact host, flow and flag
counts, and no real address or credential is in the repository. Flow byte totals are also
cross-checked against tshark's own conversation statistics, which catches accounting mistakes
a self-consistent model would hide.

The interface's tests cover the two things that are hard to see by looking: what the map
does with a capture bigger than the one in front of you, and what the inspector refuses to
show. The map is the awkward one, because a wrong picture still looks like a picture — so
these assert the properties rather than the pixels. That it keeps to the node budget it
reports, even when every group holds a single device. That no device is lost or counted
twice between what is drawn and what is stood for. That the parts of the network are drawn
beside each other rather than on top of each other. That the same capture lays out the same
way whichever order its hosts arrive in. And that drawing a map does not alter the model it
was drawn from.

One of these came from a bug report rather than from reading the code. A session with
nothing in it yet draws a message where the map goes, which meant that at the moment the
renderer was set up there was no canvas to set it up on — and nothing set it up again. So
starting a capture in a fresh session left a black rectangle where the map belonged until
the session was reloaded. That it is the same canvas afterwards, at the size of the window
rather than a canvas element's 300×150 default, is now asserted; both assertions fail if
the arrangement that caused it is put back.

The rest cover what the interface claims. That a capture it could not read is never
reported as a capture with nothing in it. That a finding cites the file its numbers count
in — frame numbers start again at 1 in every capture and line numbers at 1 in every
configuration file, so a number on its own points at something different in each. That
following a carved file's "frame 412" opens frame 412 of *that* capture. And that no filter
can be left in force with nothing on screen able to lift it.

Each of those pins a real defect, found by reading the code against captures it had never
been run on, or by looking at the running app. Each was checked by putting the defect back
and watching the test fail: a test that has only ever seen working code has not been tested
either.

The browser tests exist because the black screen above, and several faults like it, were
invisible to everything else in this section. A policy that forbade the sign-in page its own request, a map framed for an area it
was not in, pane sizes that squeezed the map until it stopped drawing, a drag that
rearranged the list on screen and told the engine nothing — each of those passed every unit
test there was, and each one a person would have noticed in seconds. So these drive the real
binary in a real browser and judge the map by its pixels: not how much of the canvas is
painted, which is always all of it, but *where* the drawing is. A check that reads the page's
text instead will happily report six devices found while the map is an empty rectangle,
which is exactly what it did before it was rewritten to look at the canvas.

Every one of them was checked the way this project asks for: the defect was put back and the
test watched to fail. The black screen leaves the canvas at its unmeasured 300×150. The
framing one needs a session whose panel sizes differ from the built-in ones, because
otherwise there is nothing for the map to be framed wrongly against; with the sizes fetched
after the map is shown rather than before it, the map ends up framed for the window as it
was and the drawing sits in the right-hand third. Removing the floor under the map leaves it
one pixel wide. Dropping `connect-src` from the sign-in page's policy stops anyone signing
in, and the test says so rather than waiting out the clock on an application that was never
asked for.

The drag is the one worth describing, because the first attempt at it could not fail. It let
go of the card with the pointer still over the grip, and a grip under the pointer is told
about the release by ordinary hit-testing whether or not it still holds the pointer — so a
drag that had quietly lost its grip looked perfectly well. The test now lets go over the
body of the card instead, which is what a person drifting off a 44-pixel grip does anyway,
and with the fault put back it fails in both browsers.

They run in WebKit as well as Chromium, because the packaged macOS application is a WebKit
window and nothing had ever tested it. Playwright's WebKit is not the same thing as the
system webview that application embeds, so this narrows the gap rather than closing it.

The first run of the workflow earned its keep by failing: WebKit on Linux would not keep
the session cookie from a plain-HTTP loopback address, something no amount of testing on
this machine could have shown, because WebKit on macOS keeps it. The sign-in tests now
cover TLS — the arrangement every browser supports — in every browser, and the plain
loopback one establishes which of the two reasons it is before deciding whether that is a
failure or a browser being within its rights.

## Contributing

Issues and pull requests are welcome. Two things make a change easy to accept:

- **A test that fails without it.** For a bug fix, put the defect back and check the test
  fails; a test that has only ever seen working code proves nothing.
- **No new capture files.** Fixtures are generated in `engine/src/fixtures.rs` so that no
  real traffic ever enters the repository. Add to that rather than attaching a pcap.

All three suites run automatically on a pull request, on two versions of Wireshark and in
two browsers, so you do not need every one of them working locally to open one.

If you are reporting a wrong map or a wrong finding, the most useful thing is what Wiremap
said and what the capture actually contains — `wiremap-engine ingest <file>` prints the
model as JSON, and it is safe to trim before sharing.

## Where the idea came from

Reading a capture as a picture of a network, rather than as a list of packets, is not an
idea this project had first. [Teleseer](https://cyberspatial.com/teleseer/) by Cyberspatial
is one of the tools built on it: a network intelligence platform that builds, in its own
words, "the network map, asset inventory, and event timeline for you" for IT, OT and
defence networks.

Wiremap is a different shape. It is a desktop app you point at a file or an interface on
the occasion you need one, it keeps everything on the machine it runs on, and it is open
source — you can read why it decided something, and change it. That was the opportunity:
an on-demand, open-source take on an idea that has mostly existed as a product.

Wiremap is not affiliated with Cyberspatial, and is neither endorsed by nor derived from
Teleseer. Teleseer is their trademark, named here only to credit where the idea came from.

## Licence

[GNU Affero General Public License v3.0](LICENSE). You may use, study, change and share
it; if you distribute a changed version, or run one as a service other people use over a
network, you have to offer them its source under the same licence.

Wiremap dissects packets with Wireshark's `tshark`, which it runs as a separate program and
does not link against. Wireshark is GPL-2.0-or-later and is not included here — install it
yourself. The optional geolocation data is DB-IP Lite, CC BY 4.0; it is downloaded by
`scripts/fetch-geo-db.sh` rather than bundled, and the attribution it requires is shown in
the interface wherever that data appears.

## Support

If Wiremap is useful to you, [sponsorship](https://github.com/sponsors/hrossoo) or
[a coffee](https://ko-fi.com/hrosso) is appreciated and entirely optional. Bug reports are
worth more.
