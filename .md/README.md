# Deepan's Cyber-Agent 2.0 — Split Documentation

The original document (`Deepan'sCyber-Agent2.0.md`, 179,400 lines) has been split into
**12 equal-sized parts** for easier handling. No content was removed or altered —
the parts reassemble exactly into the original file.

Each part contains **14,950 lines** (last part slightly less).

## Table of Contents

| Part | File | Opening Section |
|------|------|-----------------|
| 1 | [Part-01.md](Part-01.md) | Deepan'sCyber-Bot – Advanced AI Cybersecurity Agent (Core Framework & Identity) |
| 2 | [Part-02.md](Part-02.md) | Tools & Systems |
| 3 | [Part-03.md](Part-03.md) | References / Skills Library |
| 4 | [Part-04.md](Part-04.md) | GeoIP Enrichment · Windows AD Logs |
| 5 | [Part-05.md](Part-05.md) | Audit Policy · Privilege Escalation Events |
| 6 | [Part-06.md](Part-06.md) | Docker Content Trust & Container Security |
| 7 | [Part-07.md](Part-07.md) | Container Image Hardening (Distroless) |
| 8 | [Part-08.md](Part-08.md) | Threat Log Analysis |
| 9 | [Part-09.md](Part-09.md) | Certificate Pinning Handling |
| 10 | [Part-10.md](Part-10.md) | Memory Forensics (FTK Imager) |
| 11 | [Part-11.md](Part-11.md) | GitHub Gist & Code Search Monitoring |
| 12 | [Part-12.md](Part-12.md) | File Recovery & Reporting |

> Note: Because the split is by equal line count, some parts begin in the middle of a
> larger section. The "Opening Section" column shows the first heading found in each file.

## Reassemble into one file

To rebuild the original document from the parts:

```bash
for f in Part-01.md Part-02.md Part-03.md Part-04.md Part-05.md Part-06.md \
         Part-07.md Part-08.md Part-09.md Part-10.md Part-11.md Part-12.md; do
  tail -n +3 "$f"   # skip the 2-line banner header
done > Deepan'sCyber-Agent2.0.md
```
