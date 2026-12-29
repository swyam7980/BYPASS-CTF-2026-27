# Greyhaven: The Last Evacuation

Category: Forensics. Points: 150.

## Challenge

The quarantine zone of Greyhaven fell silent on September 17, 2034.

In the final hours before its collapse, an evacuation register was transmitted through the last operational relay. When the survivors returned, the original records were missing, and the recovered copies contradicted one another.

Thirteen collections of digital evidence remain scattered across abandoned systems. Reconstruct the events, distinguish authentic records from misleading artifacts, and uncover what really survived the evacuation.

**Not everything that survived can be trusted.**

Answer the four investigation questions provided in the README to reconstruct the flag.

Flag format: BYPASS_CTF{part1_part2_part3_part4}

`Greyhaven_The_Last_Evacuation.zip` contains a README, checksums and thirteen evidence folders:

| Folder | Content |
|---|---|
| 01 Incident and Dispatch | incident report, dispatch register (CSV) |
| 02 Access Control | badge directory, reader events (CSV) |
| 03 Workstation Journal | clock calibration (CSV), events (JSONL) |
| 04 Relay Mail | `.eml` files |
| 05 Browser Profile | SQLite visits and downloads |
| 06 Scanner Imaging | PNG scans with `tEXt` metadata |
| 07 Relay Telemetry | PCAP, UDP port 48100 |
| 08 Field Recorder | FAT12 disk image |
| 09 Archive Audit | SQLite transaction journal |
| 10 Recovery Fragments | `.bin` fragments and an index |
| 11 Backup Catalogue | SQLite snapshots, blackout rule |
| 12 Sealed Records | ZIP of manifest files |
| 13 Closure Attestations | closure protocol, reviews (CSV) |

The README asks four questions, and the answers must all belong to the same case:

1. Which export run was durably committed by the verified operator? (`run_id`)
2. Which relay acknowledgement confirms the accepted write of the finalized receipt? (`ack_id`)
3. What archive key is recovered from the committed document reconstruction? (`archive_key`)
4. Which closure identifier has both independent reviewers accepting the exact sealed register? (`closure_id`)

## Analysis

This is a long join across thirteen sources. Each one contains near-matches such as voided dispatches, unverified badge reads, rejected mail, cancelled downloads and NACKs. The `collection_notes.txt` in each folder says which state counts, so every step is a lookup followed by a filter. The full path is:

| Step | Evidence | Rule | Result |
|---|---|---|---|
| Dispatch | 01 | WEST, EVACUATION, ISSUED, seal ends `7C2F`, 19:28:55 to 19:29:20 UTC | `DS-224E33C1DD` |
| Session | 02 | GRANTED and VERIFIED with an active badge | `SS-F30D92BCCF` on `W-1642` at 19:29:19 |
| Run | 03 | commit within 120 s after login, in UTC | `RUN-19B7067568` |
| Mail | 04 | `X-Relay-Status: ACCEPTED` for that run | `MID-C987D7F5AE` |
| Download | 05 | HTTP 200 and COMPLETE | `DL-2830B5793CD705BD`, station `SCAN-FD31` |
| Scan | 06 | FINAL, same station and download GUID | `CAP-F69D7BBA0C` |
| Relay | 07 | ACK from 192.0.2.30 | `ACK-59B72360AA` |
| Recorder | 08 | same volume, tag and capture | `REC-498A4C4B2F`, journal `JR-9A589E77BF` |
| Transaction | 09 | COMMITTED | gives bundle, revision and document hash |
| Fragments | 10 | one candidate per index, joined, hash must match | `AK-6D62D1450D`, revision 10 |
| Snapshot | 11 | latest VERIFIED at or before 20:00:00 UTC | `SNAP-BFA91C3A00`, `M-CC6B1CD9.json` |
| Manifest | 12 | member hash equals the catalogue hash | `MAN-4D43AA2C13` |
| Closure | 13 | MEDICAL_REVIEW and GATE_REVIEW both ACCEPTED | `CL-0B39B69950` |

## Solution

### 1. Dispatch and session

```python
import sys, glob, csv, json, sqlite3, struct, zipfile, hashlib, itertools, email, os, collections
from datetime import datetime as D, timedelta as T
# directory that holds the Evidence_* folders
R = '.'
R = sys.argv[1]
g = lambda p: glob.glob(os.path.join(R, p))
rd = lambda p: list(csv.DictReader(open(g(p)[0], encoding='utf-8-sig')))
t = lambda s: D.fromisoformat(s.rstrip('Z'))

def show(h, rows):
    rows = list(rows)
    print('\n##', h, len(rows))
    [print('  ', r) for r in rows]
    return rows

def db(p, q):
    c = sqlite3.connect('file:' + g(p)[0].replace('\\', '/') + '?mode=ro', uri=True)
    c.row_factory = sqlite3.Row
    return [dict(r) for r in c.execute(q)]
ds = show('dispatch 7C2F in window', [r for r in rd('*01*/dispatch*.csv') if r['seal'].endswith('7C2F') and '2034-09-17T19:28:55Z' <= r['issued_utc'] <= '2034-09-17T19:29:20Z'])
ds = [r for r in ds if r['state'] == 'ISSUED' and r['gate'] == 'WEST' and (r['packet_class'] == 'EVACUATION')]
d = next((r for r in ds if r['dispatch_id'] == 'DS-224E33C1DD'))
rv = show('reader', [r for r in rd('*02*/reader*.csv') if r['dispatch_id'] == d['dispatch_id'] or r['seal'] == d['seal']])
bd = show('badges', [r for r in rd('*02*/badge*.csv') if r['badge'] in {x['badge'] for x in rv}])
ok = [r for r in rv if r['decision'] == 'GRANTED' and r['presence'] == 'VERIFIED' and (r['dispatch_id'] == d['dispatch_id']) and (r['seal'] == d['seal']) and any((b['badge'] == r['badge'] and b['state'] == 'ACTIVE' and (b['valid_from_utc'] <= r['event_utc'] <= b['valid_until_utc']) for b in bd))]
show('verified sessions', ok)
s = ok[0]
```

Three WEST evacuation dispatches in the window are ISSUED with a seal ending in `7C2F`: `DS-9B021E7D45`, `DS-A6FFD1072B` and `DS-224E33C1DD`. Each has a GRANTED and VERIFIED session, so try all three and see which one survives the later joins. The code above uses the one that does.

### 2. Export run and clock correction

Workstation timestamps are local. The offset for `W-1642` is -42 seconds, defined as local minus UTC, so UTC is local time plus 42 seconds. The commit logged at 19:29:07 local is 19:29:49 UTC, 30 seconds after login. The other commit in that session, `RUN-59A4561867` at 19:27:25 local, falls before the login and is rejected.

```python
cal = show('calib', [r for r in rd('*03*/clock*.csv') if r['workstation'] == s['workstation']])
off = [int(r['offset_seconds']) for r in cal if r['quality'] == 'LOCKED'][0]
ev = [json.loads(l) for l in open(g('*03*/*.jsonl')[0], encoding='utf-8')]
ev = [e for e in ev if e['dispatch_id'] == d['dispatch_id'] or e['session_id'] == s['session_id']]
for e in ev:
    e['delta'] = (t(e['local_timestamp']) - T(seconds=off) - t(s['event_utc'])).total_seconds()
show('events', sorted(ev, key=lambda e: e['delta']))
runs = [e for e in ev if 'COMMIT' in e['event_type'] and 0 <= e['delta'] <= 120 and (e['session_id'] == s['session_id']) and (e['workstation'] == s['workstation'])]
show('RUN', runs)
run = runs[0]['run_id']
```

### 3. Mail, download and scan

Follow the ACCEPTED relay mail for that run to a completed download, then to the FINAL scan whose PNG `tEXt` metadata has the same station and download GUID. The same run also has REJECTED and DRAFT mail, and the accepted message has an interrupted and a cancelled download.

```python
ms = [(email.message_from_binary_file(open(f, 'rb')), f) for f in g('*04*/mail/*')]
m = show('mail', [(m['X-Relay-Run'], m['X-Relay-Status'], m['Message-ID'], m['Date'], m['From']) for m, f in ms if any((e['run_id'] in m.as_string() for e in ev)) or d['dispatch_id'] in m.as_string()])
mid = {x[2].strip('<>') for x in m if x[1] == 'ACCEPTED' and x[0] == run}
v = show('visits+dl', [r for r in db('*05*/*.sqlite', 'select * from visits left join downloads using(visit_id)') if r['source_message'] in mid])
v = [r for r in v if r['http_status'] == 200 and r['state'] == 'COMPLETE']
sc = []
for f in g('*06*/scans/*'):
    b = open(f, 'rb').read()
    o = 8
    k = {'f': os.path.basename(f)}
    while o < len(b):
        n, = struct.unpack('>I', b[o:o + 4])
        if b[o + 4:o + 8] == b'tEXt':
            a, _, c = b[o + 8:o + 8 + n].decode('latin1').partition('\x00')
            k[a] = c
        o += 12 + n
    sc.append(k)
sc = show('scans', [k for k in sc if k.get('DownloadGUID') in {r['download_guid'] for r in v}])
sc = [k for k in sc if k['CaptureState'] == 'FINAL' and any((k['Station'] == r['station'] and k['DownloadGUID'] == r['download_guid'] for r in v))]
```

### 4. Relay acknowledgement

The telemetry packets carry JSON over UDP. The first relay attempt got a NACK with its own identifier, `ACK-27E8293256`, so filter on the ACK event from the relay's address.

```python
p = open(g('*07*/*.pcap')[0], 'rb').read()
o = 24
pk = []
while o < len(p):
    ts, us, n, _ = struct.unpack('<4I', p[o:o + 16])
    q = p[o + 16:o + 16 + n]
    o += 16 + n
    pk.append((str(D(1970, 1, 1) + T(seconds=ts, microseconds=us)), '.'.join(map(str, q[26:30])), struct.unpack('>HH', q[34:38]), json.loads(q[42:])))
pk = show('packets', [x for x in pk if x[3]['capture_id'] in {k['CaptureID'] for k in sc}])
ack = [x[3] for x in pk if x[3]['event'] == 'ACK' and x[1] == '192.0.2.30' and (x[3]['station'] == sc[0]['Station'])]
show('ACK', ack)
a = ack[0]
```

### 5. Recorder image

Read the FAT12 volume directly: parse the boot sector, follow cluster chains and include deleted entries. The matching record links the relay capture to the archive journal.

```python
img = open(g('*08*/*.img')[0], 'rb').read()
bps, spc, rs, nf, ne = struct.unpack('<HBHBH', img[11:19])
spf, = struct.unpack('<H', img[22:24])
fat = img[rs * bps:]
root = (rs + nf * spf) * bps
data = root + ne * 32

def nx(c):
    w, = struct.unpack('<H', fat[c * 3 // 2:c * 3 // 2 + 2])
    return w >> 4 if c & 1 else w & 4095

def rf(c):
    r = b''
    while 2 <= c < 4080:
        r += img[data + (c - 2) * spc * bps:data + (c - 1) * spc * bps]
        c = nx(c)
    return r
files = []

def walk(buf, path):
    for i in range(0, len(buf), 32):
        e = buf[i:i + 32]
        if e[0] == 0:
            break
        if e[11] == 15 or e[11] & 8 or e[:1] == b'.':
            continue
        nm = path + e[:11].decode('latin1')
        c, sz = struct.unpack('<HI', e[26:32])
        if e[11] & 16:
            walk(rf(c), nm.strip() + '/')
        else:
            files.append((nm, hex(e[0]), (rf(c) if e[0] != 229 else img[data + (c - 2) * spc * bps:])[:sz]))
walk(img[root:data], '')
fr = show('recorder', [f for f in files if a['record_tag'].encode() in f[2] or a['capture_id'].encode() in f[2]])
recs = []
for f in fr:
    try:
        recs.append(json.loads(f[2]))
    except Exception:
        recs.append(dict((l.split('=', 1) if '=' in l else l.split(':', 1) for l in f[2].decode().split('\n') if '=' in l or ':' in l)))
vals = {str(x).strip() for r in recs for x in r.values()}
tx = show('tx', [r for r in db('*09*/*.sqlite', 'select * from transactions') if r['journal_ref'] in vals or r['record_id'] in vals])
```

### 6. Document reconstruction

Each fragment index has several candidate byte streams. Try every combination and keep the one matching the committed digest:

```python
cat = rd('*10*/*.csv')
keys = []
for x in [x for x in tx if x['state'] == 'COMMITTED']:
    by = collections.defaultdict(list)
    for r in cat:
        if r['bundle_id'] == x['bundle_id'] and int(r['revision']) == x['revision']:
            by[int(r['fragment_index'])].append(open(g('*10*/fragments/' + r['filename'])[0], 'rb').read())
    for c in itertools.product(*[by[k] for k in sorted(by)]):
        b = b''.join(c)
        if hashlib.sha256(b).hexdigest() == x['document_sha256']:
            print('MATCH', b.decode())
            keys.append(b)
doc = keys[0].decode()
```

### 7. Snapshot, manifest and closure

List the snapshots of the archive key with their manifests and the closures that reference each manifest hash:

```python
sn = show('snapshots', sorted([r for r in db('*11*/*.sqlite', 'select * from snapshots') if r['archive_key'] in doc], key=lambda r: r['created_utc']))
z = zipfile.ZipFile(g('*12*/*.zip')[0])
cr = rd('*13*/*.csv')
for r in sn:
    b = z.read(r['member_name'])
    h = hashlib.sha256(b).hexdigest()
    print('\n', r['snapshot_id'], r['revision'], r['state'], r['created_utc'], h == r['member_sha256'], b.decode())
    mf = json.loads(b)['manifest_id']
    show('closures', [c for c in cr if c['member_sha256'] == h or c['manifest_id'] == mf])
```

The archive key has four snapshots at revision 10. One is UNVERIFIED, one is an older VERIFIED copy, and one was made after the blackout. The remaining one is the latest VERIFIED at or before 20:00:00 UTC. Its hash (`56e7eaac...`) is the hash that both reviewers accepted under `CL-0B39B69950`.

The flag joins the four answers in README order.

## Flag

```
BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}
```
