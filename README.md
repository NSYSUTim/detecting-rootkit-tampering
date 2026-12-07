# Detecting Rootkit Tampering

Uses eBPF to detect hidden or altered entries in Linux directory listings. The detector compares kernel, system-call, and library views and can recover differing entries, including replacements that leave the entry count unchanged.

## Final report

Latest capstone report, *Detecting Directory Entry Hiding and Tampering by Linux Rootkits: Cross-Layer Consistency Checking with eBPF and Difference Recovery Using IBLT* (updated 2026-12-07 with the final title and figures, the library-layer extension, name and file-content recovery, and verified intrusion reports):

- English — [PDF](paper/final/Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.pdf) · [Word](paper/final/Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.docx?raw=true)
- 中文 — [PDF](paper/final/Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.pdf) · [Word](paper/final/Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.docx?raw=true)

Earlier versions and provenance hashes are listed in [paper/final/](paper/final/README.md).

## Poster and slides

- [Capstone poster (PPTX)](paper/presentations/Poster_Capstone_Project_EN.pptx?raw=true)
- [English presentation slides (PPTX, demo not included)](paper/presentations/Slides_Demo_Not_Yet_Added_EN.pptx?raw=true)

## Try the demo

From the repository root, run the four-scene English replay with Python 3.10 or newer. Press Enter between scenes.

```sh
python -B demo/replay.py --en --interactive
```

The replay recomputes kernel–syscall recovery from saved observations and shows recorded timing and library-layer results. The [demo guide](demo/README.md) also covers live scanning of a test directory.

## How it works

- **Kernel–syscall (K–S)** — eBPF observes accepted `filldir64` entries, which are compared with the entries returned by `getdents64`.
- **Syscall–library (S–L)** — a controlled process supplies `getdents64` and `readdir64()` output from the same listing.
- **Detection and recovery** — fingerprints flag differences. An Invertible Bloom Lookup Table (IBLT) recovers and verifies differing entry identities when decoding succeeds. A separate completion check flags some premature enumeration endings.

## Evaluation

Controlled experiments ran on Ubuntu 22.04.5 LTS and Ubuntu 26.04.1 LTS.

| Evaluation | Observed result |
|---|---|
| [Ubuntu 26.04.1 controlled matrix](ubuntu26/rerun_20261114/README_zh-TW.md) | 576/576 positive batches detected, 0/720 control batches flagged, and exact difference recovery in all 11,520 positive listings in this matrix. |
| Public rootkit tests | Valid tests detected the evaluated CARAXES, [Singularity](ubuntu26_extended_20261115/updates/20261115_singularity/RESULTS.json), and [Medusa](ubuntu26_extended_20261115/updates/20261115_medusa/RESULTS.json) hiding behaviors. For Medusa, 162 valid positive scans alerted and recovered the differences, 180 normal scans raised no alert, and 18 scans were invalid. |
| Separate comparisons | [Trace of the Times](ubuntu26_extended_20261115/updates/20261116_trace_normal/RESULTS.json) flagged 1/10 normal batches under load with function grouping. [Decloaker v0.0.9](docs/D9_DECLOAKER_FORMAL_RESULTS_zh-TW.md) flagged 0/180 hiding scans in a test where the full paths remained accessible. |

## Review scope

Recovery is limited to identities present in an observed view and depends on IBLT decoding. Incomplete observations are reported separately. The rates above describe the tested conditions. See the [artifact scope](ARTIFACT_SCOPE.md) for the evidence and experiment inventory.

## License

The original user-space code is MIT-licensed. The original Linux eBPF probes are GPL-2.0-only. See the [licensing scope](LICENSING.md) for the covered files and third-party notices.
