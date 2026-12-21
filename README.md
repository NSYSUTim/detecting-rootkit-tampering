# Detecting Rootkit Tampering

> **Accepted · [eBPF Summit 2027: Security Edition](https://ebpf.io/summit-2027/)**
>
> This project has been accepted for presentation at **eBPF Summit 2027: Security Edition** on **January 27, 2027**.
>
> Talk title: *Did userspace see the same files as the kernel? Catching rootkit directory tampering with eBPF*

Uses eBPF to detect hidden or altered entries in Linux directory listings. The detector compares kernel, system-call, and library views and can recover differing entries, including replacements that leave the entry count unchanged.

## Final report

Capstone report, *Detecting Directory Entry Hiding and Tampering by Linux Rootkits: Cross-Layer Consistency Checking with eBPF and Difference Recovery Using IBLT*. The 2026-12-21 edition, in English and Chinese, adds the three-method cost comparison that separates startup, normal-baseline construction and complete-check time, and corrects the library-layer future work: a probe on libc's readdir alone cannot see filtering by a preloaded wrapper, so the probe must sit on the readdir each program actually calls.

- English — [PDF](paper/final/Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.pdf) · [Word](paper/final/Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.docx?raw=true)
- 中文 — [PDF](paper/final/Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.pdf) · [Word](paper/final/Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.docx?raw=true)

The latest report files and their hashes are listed in [paper/final/](paper/final/README.md).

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

## Common-condition cost comparison

Three fresh boots, 360 measured checks, 108 warmups and 300 separate Trace calibration batches on the same Ubuntu 22.04 VM (Linux 6.8, 4 vCPU, about 4 GiB RAM, ext4). See the [full comparison](comparison/three_method_cost_20261220/README.md) and [timing CSV](comparison/three_method_cost_20261220/measurements.csv).

For 512 ordinary files plus 16 targets, medians are:

| Method | Startup (s) | Ready-to-result, normal (ms) | Ready-to-result, hiding (ms) |
|---|---:|---:|---:|
| Current K–S scanner | 2.076 | 8.436 | 10.195 |
| Trace of the Times, fun/shift, fixed alpha 0.05 | 7.210 | 2754.910 | 3757.137 |
| Official Decloaker v0.0.9 | 0.296 | 1109.079 | 1121.004 |

Trace uses 100 listings per decision and separately takes about 138.295 s to collect/fit its 50-batch normal model for this directory size. Reusing the observers is a research-adapter mode, not a claim that the original Trace CLI is resident. Each new program launch must pay startup. Decloaker's official CLI restarts for every scan, giving full-request medians of 1.409/1.423 s, and alerted on 0/60 hiding checks in this enumeration-only hiding model where full paths remained accessible. Its numbers are scan-completion times, not successful detection latency. Trace normal alarms were 15/30 and 18/30 at the two sizes with this fixed threshold, so cost does not imply equal effectiveness.

The common comparison covers 64+16 and 512+16 files. At 4096+16, the default Trace collector lost events in pilots, so incomplete runs were kept as diagnostics and not speed-ranked. This is not a 512-file capacity limit of the K–S scanner. The [PID binding correction](comparison/three_method_cost_20261220/PID_FIX_zh-TW.md), failed attempt and full rerun are documented.

## strace-to-eBPF collector pilot

A separate [controlled S–L pilot](comparison/sl_ebpf_pilot_20261221/README.md) publishes 120 timed checks, 36 warmups, raw observations, source snapshots and an offline verifier. For 512 ordinary files plus 16 targets, replacing only the strace syscall collector reduced ready-to-result medians from 51.081/49.799 ms to 41.214/41.539 ms (normal/filtering). Adding outer readdir probes gave 49.994/49.353 ms. BPF initialization and L-probe attachment are reported separately. This is one boot with a test-only filtering shim and explicitly selected symbols; it does not establish automatic full-system coverage. The pilot also confirms that probing libc alone misses filtering performed by the outer wrapper.

## Review scope

Recovery is limited to identities present in an observed view and depends on IBLT decoding. Incomplete observations are reported separately. The rates above describe the tested conditions. See the [artifact scope](ARTIFACT_SCOPE.md) for the evidence and experiment inventory.

## License

The original user-space code is MIT-licensed. The original Linux eBPF probes are GPL-2.0-only. See the [licensing scope](LICENSING.md) for the covered files and third-party notices.

