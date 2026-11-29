# wsproject

Public educational Wireshark lab CLI for capturing and analyzing **SMTP**, **DNS (UDP/TCP)**, and **Traceroute (UDP port 53 + ICMP)** traffic using Python 3.9+ stdlib and TShark PDML (`tshark -2 -T pdml`).

## Evidence included

The [evidence index](evidence/evidence-index.md) maps all 13 experiments to capture frames, console logs and marked screenshots. Run the analysis on a fresh clone with Python and TShark.

- Three original captures for SMTP, DNS and traceroute, with capture hashes in [SHA256SUMS.txt](evidence/SHA256SUMS.txt).
- 21 marked Wireshark screenshots in [evidence/images/](evidence/images/).
- Analysis tables and JSON in [evidence/results/](evidence/results/).

From the repo root, verify the published evidence and regenerate the analysis into `out/replay`.

```bash
(cd evidence && sha256sum -c SHA256SUMS.txt)
python3 -m wsproject verify --out evidence/results --images evidence/images
python3 -m wsproject analyze all \
  --smtp evidence/reference/smtp-2026.pcapng \
  --dns evidence/dns_udp_tcp.pcapng \
  --trace evidence/traceroute.pcapng \
  --out out/replay
```

## Prerequisites (WSL Ubuntu)

Install Python 3.9+, TShark/dumpcap, BIND `nslookup`, and `traceroute`:

```bash
sudo apt update
sudo apt install -y python3 tshark wireshark-common dnsutils traceroute
```

Check local environment readiness (zero network activity):

```bash
python3 -m wsproject doctor
```

## Usage (WSL Ubuntu)

### 1. Capture DNS & Traceroute

On WSL Ubuntu, packet capture with `dumpcap` typically runs on `eth0` and requires capture privileges (**root/`sudo`** or non-root `wireshark` group capabilities on `dumpcap`).

**Option A — Capture with `sudo` on WSL Ubuntu**

Because `sudo` already runs the process as root, pass `--no-sudo` to `capture trace` so ICMP traceroute does not nest another `sudo` call:

```bash
sudo python3 -m wsproject capture dns --out ./out --interface eth0
sudo python3 -m wsproject capture trace --out ./out --interface eth0 --no-sudo
```

**Option B — Capture as a member of the `wireshark` group**

`capture dns` runs without `sudo`, while `capture trace` invokes `sudo` only for `traceroute -n -I`:

```bash
python3 -m wsproject capture dns --out ./out --interface eth0
python3 -m wsproject capture trace --out ./out --interface eth0
```

Linux `traceroute` sends several probes in parallel across consecutive TTLs. The console logs show hops up to and including the destination when it replies. `trace_probes.csv` includes probes already in flight at higher TTLs and identifies them by their original frame numbers.

### 2. Analyze Captures

Analyze each protocol individually or all three together (accepts `.pcap`, `.pcapng`, or `.pdml`):

```bash
python3 -m wsproject analyze smtp --smtp ./captures/smtp-2026.pcapng --out ./out
python3 -m wsproject analyze dns --dns ./out/dns_udp_tcp.pcapng --out ./out --query-name tuoitre.vn
python3 -m wsproject analyze trace --trace ./out/traceroute.pcapng --out ./out --target 8.8.8.8

# Or run all three in one command:
python3 -m wsproject analyze all \
  --smtp ./captures/smtp-2026.pcapng \
  --dns ./out/dns_udp_tcp.pcapng \
  --trace ./out/traceroute.pcapng \
  --out ./out \
  --query-name tuoitre.vn \
  --target 8.8.8.8
```

Outputs are written deterministically under `./out/smtp/`, `./out/dns/`, and `./out/trace/`.

### 3. Verify Outputs (and Optional Marked Images)

Verify the analysis JSON files, capture hashes, frame references, and comparison CSVs. The DNS comparison includes first-packet-to-answer time. The traceroute comparison includes capture-derived hop counts and every probe is available in `trace_probes.csv`.

```bash
python3 -m wsproject verify --out ./out
```

Optionally verify marked screenshot files prefixed `01` through `13`:

```bash
python3 -m wsproject verify --out ./out --images ./screenshots
```

### 4. Package Submission Zip

Build a non-overwriting submission zip containing **only** the two named captures in `--out` (`dns_udp_tcp.pcapng`, `traceroute.pcapng`) and the report `.pdf`:

```bash
python3 -m wsproject package --out ./out --ids 22120001_22120002 --pdf ./report.pdf
```

`--ids` requires two or three numeric IDs joined by `_` (e.g., `22120001_22120002` or `22120001_22120002_22120003`). The archive is written to `./out/<IDS>.zip` (refusing to overwrite an existing zip) with exact paths:

- `<IDS>/Package/dns_udp_tcp.pcapng`
- `<IDS>/Package/traceroute.pcapng`
- `<IDS>/<IDS>.pdf`

## Unit Tests

Built-in `unittest` tests require no external dependencies, no TShark invocation, and no real capture data (synthetic PDML fixtures only):

```bash
python3 -m unittest discover -s tests -v
```

Test coverage includes:

- **PDML flags** check masked DNS values in TShark 4.x, including false values with a nonzero unmasked field.
- **CLI tests** check command dispatch, required arguments, hash and frame verification, image prefixes, and the contents and overwrite behavior of the submission archive.
