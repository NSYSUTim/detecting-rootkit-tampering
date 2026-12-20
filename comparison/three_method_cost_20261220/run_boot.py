"""One append-only, native-VM cost block with mutually exclusive detectors."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import select
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
MODULE = "kicba_d7_hiding"
RUNTIME = "/home/kicba/kicba-live-demo-20261122-r1/runtime/python310"


def save(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=True, indent=2, allow_nan=False)


def sha(path):
    with Path(path).open("rb") as stream:
        value = hashlib.file_digest(stream, "sha256") if hasattr(hashlib, "file_digest") else None
        if value is not None:
            return value.hexdigest()
        hasher = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(block)
        return hasher.hexdigest()


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"{argv}: {result.stderr}")
    return result.stdout


def modules():
    return {line.split()[0] for line in Path("/proc/modules").read_text().splitlines()}


def set_state(state):
    if MODULE in modules():
        command(["rmmod", MODULE])
    if state == "hiding":
        command(["insmod", str(ROOT / "bin" / (MODULE + ".ko")), "magic_word=caraxes", "counter_comm=ls"])


def observe(directory):
    result = subprocess.run(["ls", "-1", "--quoting-style=literal", str(directory)],
                            capture_output=True, text=True, check=True)
    return sorted(result.stdout.splitlines())


def environment():
    return dict(hostname=platform.node(), kernel=platform.release(),
                boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                os_release=Path("/etc/os-release").read_text(),
                cpuinfo=Path("/proc/cpuinfo").read_text(), meminfo=Path("/proc/meminfo").read_text(),
                mounts=command(["findmnt", "-T", str(ROOT), "-n", "-o", "SOURCE,FSTYPE,TARGET,FSROOT"]),
                modules=Path("/proc/modules").read_text(),
                probes=Path("/sys/kernel/debug/tracing/kprobe_events").read_text(),
                packages=subprocess.run(["dpkg-query", "-W"], capture_output=True, text=True).stdout,
                processes=command(["ps", "-eo", "pid,comm,pcpu,pmem,args", "--sort=-pcpu"]),
                python=sys.version, runtime=RUNTIME,
                build=json.loads((ROOT / "BUILD.json").read_text()),
                source_manifest_sha256=sha(ROOT / "SOURCE_MANIFEST.json"),
                config_sha256=sha(ROOT / "config.json"))


class Worker:
    def __init__(self, method, destination, config, device):
        self.method, self.destination, self.config = method, destination, config
        destination.mkdir()
        self.stderr = (destination / "worker.stderr").open("x")
        argv = [sys.executable, "-B", "-u", str(ROOT / "worker.py"), method,
                "--config", str(ROOT / "config.json"), "--ours", str(ROOT / "sources/ours"),
                "--trace", str(ROOT / "sources/trace"), "--probe", str(ROOT / "bin/enum_probe"),
                "--decloaker", str(ROOT / "sources/decloaker/decloaker"), "--device", device]
        env = dict(os.environ, LC_ALL="C", TZ="UTC", OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1",
                   PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=RUNTIME)
        self.start = time.monotonic_ns()
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr,
                                        text=True, bufsize=1, env=env)
        try:
            ready = self.read(timeout=config["request_timeout_seconds"])
        except BaseException:
            self.close()
            raise
        if ready.get("event") != "ready":
            raise RuntimeError("worker did not become ready")
        self.startup = dict(ready, process_created_ns=self.start,
                            startup_ns=ready["ready_ns"]-self.start, pid=self.process.pid)
        save(destination / "startup.json", self.startup)

    def read(self, timeout=None):
        timeout = timeout or self.config["request_timeout_seconds"]
        if not select.select([self.process.stdout], [], [], timeout)[0]:
            raise TimeoutError("worker response timeout: " + self.method)
        line = self.process.stdout.readline()
        if not line:
            self.process.wait(timeout=10)
            raise RuntimeError(f"worker {self.method} exited {self.process.returncode}; see {self.destination}/worker.stderr")
        return json.loads(line)

    def request(self, value):
        self.process.stdin.write(json.dumps(value) + "\n")
        self.process.stdin.flush()
        return self.read()

    def close(self):
        if self.process.poll() is None:
            try:
                self.process.stdin.write('{"action":"stop"}\n')
                self.process.stdin.flush()
                self.process.wait(timeout=30)
            except BaseException:
                self.process.kill()
                self.process.wait(timeout=10)
        self.stderr.close()
        # Remove only this worker's own explicitly named tracefs entry if it died before finally.
        prefix = "kicba_completion_" + str(self.process.pid) + "_"
        trace = Path("/sys/kernel/debug/tracing")
        for line in (trace / "kprobe_events").read_text().splitlines():
            event = line.split()[0].split("/")[-1]
            if event.startswith(prefix):
                descriptor = os.open(str(trace / "kprobe_events"), os.O_WRONLY | os.O_APPEND)
                try:
                    os.write(descriptor, ("-:kprobes/" + event + "\n").encode())
                finally:
                    os.close(descriptor)


def fixture(directory, visible, targets):
    directory.mkdir()
    for index in range(visible):
        (directory / (f"v_{index:08d}_" + "a"*13)).touch()
    for index in range(targets):
        (directory / (f"h_caraxes_{index:08d}_" + "b"*5)).touch()
    command(["sync"])
    rows = [dict(name=entry.name, inode=entry.stat().st_ino, size=entry.stat().st_size)
            for entry in directory.iterdir()]
    if any(len(row["name"]) != 24 for row in rows):
        raise RuntimeError("fixture name-length mismatch")
    return sorted(rows, key=lambda item: item["name"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--boot-index", type=int, required=True)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    config = json.loads((ROOT / "config.json").read_text())
    if os.geteuid() != 0 or platform.node() != config["hostname"] or platform.release() != config["kernel"]:
        raise RuntimeError("wrong native VM")
    for family in ("-4", "-6"):
        if command(["ip", family, "route", "show", "default"]).strip():
            raise RuntimeError("default route present")
    lock_stream = (ROOT / ".collection.lock").open("a")
    fcntl.flock(lock_stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if any(name.startswith(("kicba_", "caraxes", "diamorphine", "medusa")) for name in modules()):
        raise RuntimeError("another research module is loaded")
    if Path("/sys/kernel/debug/tracing/kprobe_events").read_text().strip():
        raise RuntimeError("unexpected pre-existing dynamic probes")
    for name, expected in json.loads((ROOT / "SOURCE_MANIFEST.json").read_text())["sha256"].items():
        if sha(ROOT / name) != expected:
            raise RuntimeError("source changed since preparation: " + name)
    args.output.mkdir(parents=True, exist_ok=False)
    save(args.output / "environment_before.json", environment())
    device = command(["findmnt", "-T", str(ROOT), "-n", "-e", "-o", "SOURCE"]).strip()
    if command(["findmnt", "-T", str(ROOT), "-n", "-o", "FSTYPE"]).strip() != "ext4":
        raise RuntimeError("common fixture must be ext4")
    randomizer = random.Random(config["seed"])
    orders = list(itertools.permutations(config["methods"]))
    randomizer.shuffle(orders)
    if args.pilot:
        sizes, warmups, repetitions, training = config["visible_counts"], 1, 1, 12
    else:
        sizes, warmups, repetitions, training = config["visible_counts"], config["warmups"], config["repetitions"], config["trace_training_batches"]
    all_rows, plan = [], []
    active = None
    try:
        for size_index, visible in enumerate(sizes):
            cell = args.output / f"visible_{visible:05d}"
            cell.mkdir()
            directory = cell / "fixture"
            truth = fixture(directory, visible, config["target_count"])
            save(cell / "fixture_before.json", truth)
            methods = orders[((args.boot_index-1)*len(sizes)+size_index) % len(orders)]
            states = config["states"] if args.boot_index % 2 else list(reversed(config["states"]))
            plan.append(dict(visible=visible, methods=methods, states=states))
            for method in methods:
                set_state("normal")
                print(json.dumps(dict(event="starting", method=method, visible=visible, boot=args.boot_index, pilot=args.pilot)), flush=True)
                active = Worker(method, cell / method, config, device)
                if method == "trace":
                    training_rows = []
                    acquisition = 0
                    for index in range(training):
                        row = active.request(dict(action="scan", directory=str(directory), state="normal", training=True))
                        acquisition += row["check_ns"]
                        row.update(method=method, state="normal", phase="calibration", index=index,
                                   visible=visible, boot_index=args.boot_index)
                        training_rows.append(row)
                        save(cell / method / f"calibration_{index:03d}.json", row)
                        active.request(dict(action="persist", path=str(cell / method / "raw" / f"calibration_{index:03d}")))
                        if row.get("measurement_valid") is not True:
                            raise RuntimeError("invalid calibration observation; retained and stopped")
                        if (index+1) % 5 == 0 or index+1 == training:
                            print(json.dumps(dict(event="calibration", visible=visible, batches=index+1, total=training)), flush=True)
                        time.sleep(config["rest_seconds"])
                    fit = active.request(dict(action="fit", rows=training_rows))
                    save(cell / method / "calibration_summary.json", dict(acquisition_ns=acquisition,
                         fit_ns=fit["fit_ns"], total_ns=acquisition+fit["fit_ns"], model=fit["model"], batches=training))
                for state in states:
                    set_state(state)
                    expected = sorted(row["name"] for row in truth if state != "hiding" or "caraxes" not in row["name"])
                    observed = observe(directory)
                    save(cell / method / (state + "_oracle_before.json"), dict(expected=expected, observed=observed))
                    if observed != expected:
                        raise RuntimeError("common treatment oracle mismatch")
                    for index in range(warmups + repetitions):
                        phase = "warmup" if index < warmups else "measured"
                        repetition = index if phase == "warmup" else index-warmups
                        row = active.request(dict(action="scan", directory=str(directory), state=state))
                        row.update(method=method, visible=visible, targets=config["target_count"],
                                   boot_index=args.boot_index, state=state, phase=phase, index=repetition,
                                   expected_positive=state == "hiding")
                        save(cell / method / f"{state}_{phase}_{repetition:03d}.json", row)
                        all_rows.append(row)
                        active.request(dict(action="persist", path=str(cell / method / "raw" / f"{state}_{phase}_{repetition:03d}")))
                        if row.get("measurement_valid") is not True or row.get("verdict") in ("invalid", "inconclusive"):
                            raise RuntimeError("detector produced an invalid measurement; retained and stopped")
                        time.sleep(config["rest_seconds"])
                    observed = observe(directory)
                    save(cell / method / (state + "_oracle_after.json"), dict(expected=expected, observed=observed))
                    if observed != expected:
                        raise RuntimeError("common fixture changed during the method")
                    print(json.dumps(dict(event="condition_complete", method=method, visible=visible, state=state,
                                          measured=repetitions, warmup=warmups)), flush=True)
                set_state("normal")
                active.close()
                active = None
            after = sorted([dict(name=entry.name, inode=entry.stat().st_ino, size=entry.stat().st_size)
                            for entry in directory.iterdir()], key=lambda item: item["name"])
            save(cell / "fixture_after.json", after)
            if truth != after:
                raise RuntimeError("fixture identity changed")
        save(args.output / "plan.json", plan)
        save(args.output / "environment_after.json", environment())
        if Path("/sys/kernel/debug/tracing/kprobe_events").read_text().strip():
            raise RuntimeError("a detector left dynamic probes attached")
        save(args.output / "completed.json", dict(status="complete", pilot=args.pilot,
             boot_index=args.boot_index, boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
             measured=sum(row["phase"] == "measured" for row in all_rows), warmup=sum(row["phase"] == "warmup" for row in all_rows),
             completed_utc=datetime.now(timezone.utc).isoformat()))
        print(json.dumps(dict(event="boot_complete", boot=args.boot_index, pilot=args.pilot)), flush=True)
    except BaseException:
        save(args.output / "failure.json", dict(error=traceback.format_exc(), recorded_utc=datetime.now(timezone.utc).isoformat()))
        raise
    finally:
        if active is not None:
            active.close()
        set_state("normal")


if __name__ == "__main__":
    main()
