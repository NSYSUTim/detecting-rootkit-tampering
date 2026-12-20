"""Instrumented lifecycle wrappers; JSON requests and saved native results."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time


def cpu():
    own, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    return own.ru_utime + own.ru_stime, children.ru_utime + children.ru_stime


def emit(record):
    print(json.dumps(record, ensure_ascii=True, allow_nan=False), flush=True)


class Decloaker:
    def __init__(self, binary, device, expected_sha256):
        from bcc import BPF
        self.binary, self.device = str(binary), device
        if hashlib.sha256(Path(binary).read_bytes()).hexdigest() != expected_sha256:
            raise RuntimeError("official Decloaker binary identity mismatch")
        self.bpf = BPF(text="""
#include <uapi/linux/ptrace.h>
BPF_HASH(ready_by_pid, u32, u64, 4096);
BPF_HASH(runtime_by_pid, u32, u64, 4096);
int mark_runtime(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 now = bpf_ktime_get_ns();
    runtime_by_pid.update(&pid, &now);
    return 0;
}
int mark_ready(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!ready_by_pid.lookup(&pid)) {
        u64 now = bpf_ktime_get_ns();
        ready_by_pid.update(&pid, &now);
    }
    return 0;
}
""")
        self.bpf.attach_uprobe(name=self.binary, sym="main.diskLs", fn_name="mark_runtime")
        self.bpf.attach_uprobe(name=self.binary,
            sym="github.com/gustavo-iniguez-goya/go-diskfs/filesystem/ext4.(*FileSystem).Stat", fn_name="mark_ready")

    def scan(self, directory):
        before = time.monotonic_ns()
        process = subprocess.Popen([self.binary, "--format=json", "--log-level=detection", "disk", "ls",
                                    "--dev=" + self.device, "--compare", str(directory)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = process.communicate(timeout=120)
        except BaseException:
            process.kill()
            process.communicate()
            raise
        received = time.monotonic_ns()
        alarm = "HIDDEN" in (stdout + "\n" + stderr).upper()
        entry = self.bpf["ready_by_pid"].get(ctypes.c_uint(process.pid))
        runtime = self.bpf["runtime_by_pid"].get(ctypes.c_uint(process.pid))
        if entry is None or runtime is None:
            raise RuntimeError("Decloaker runtime/filesystem-ready marker missing")
        ready = int(entry.value)
        runtime_ready = int(runtime.value)
        del self.bpf["ready_by_pid"][ctypes.c_uint(process.pid)]
        del self.bpf["runtime_by_pid"][ctypes.c_uint(process.pid)]
        finished = time.monotonic_ns()
        if process.returncode or not before <= runtime_ready <= ready <= received <= finished:
            raise RuntimeError("Decloaker execution/clock decomposition invalid")
        return dict(measurement_valid=True, alarm=alarm, verdict="alarm" if alarm else "no_alarm",
                    returncode=process.returncode, stdout=stdout, stderr=stderr, process_id=process.pid,
                    request_start_ns=before, method_ready_ns=ready, result_ready_ns=finished,
                    startup_ns=ready-before, check_ns=finished-ready, request_ns=finished-before,
                    runtime_ready_ns=runtime_ready, process_init_ns=runtime_ready-before,
                    filesystem_init_ns=ready-runtime_ready,
                    output_received_ns=received, lifecycle="new official process for every request")

    def close(self):
        self.bpf.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("method", choices=("ours", "trace", "decloaker"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--ours", type=Path, required=True)
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--decloaker", type=Path, required=True)
    parser.add_argument("--device", required=True)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    if os.geteuid() != 0:
        raise RuntimeError("native root VM required")
    if args.method == "ours":
        sys.path[:0] = [str(args.ours), str(args.ours / "src")]
        from call_completion.measurement import new_call_measurement, CallMeasurement
        base = new_call_measurement(probe=args.probe, cells=config["iblt_cells"])
        engine = CallMeasurement(base)
    elif args.method == "trace":
        from trace_engine import TraceEngine
        engine = TraceEngine(args.trace, config)
        base = None
    else:
        base = None
        engine = Decloaker(args.decloaker, args.device, config["decloaker_sha256"])
    libraries = {"numpy": engine.np.__version__, "scipy": __import__("scipy").__version__} if args.method == "trace" else {}
    emit(dict(event="ready", ready_ns=time.monotonic_ns(), method=args.method, libraries=libraries,
              kind="measurement_helper" if args.method == "decloaker" else "detector"))
    try:
        for line in sys.stdin:
            request = json.loads(line)
            if request["action"] == "stop":
                break
            if request["action"] == "persist":
                if args.method == "trace":
                    engine.persist(request["path"])
                emit(dict(event="persisted"))
                continue
            if request["action"] == "fit":
                start = time.monotonic_ns()
                model = engine.fit(request["rows"])
                end = time.monotonic_ns()
                emit(dict(event="fitted", fit_ns=end-start, model=model))
                continue
            start_cpu = cpu()
            start = time.monotonic_ns()
            if args.method == "ours":
                result = engine.scan(Path(request["directory"]), config["buffer_size"])
                result["method_ready_ns"] = start
            elif args.method == "trace":
                result = engine.scan(Path(request["directory"]), hidden=request["state"] == "hiding",
                                     training=request.get("training", False))
                result["method_ready_ns"] = start
            else:
                result = engine.scan(Path(request["directory"]))
            end = time.monotonic_ns()
            end_cpu = cpu()
            if args.method != "decloaker":
                result.update(request_start_ns=start, result_ready_ns=end, check_ns=end-start,
                              request_ns=end-start, startup_ns=0)
            result.update(event="result", observer_cpu_ns=round((end_cpu[0]-start_cpu[0])*1e9),
                          children_cpu_ns=round((end_cpu[1]-start_cpu[1])*1e9),
                          maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            emit(result)
    finally:
        if base is not None:
            base.close()
        else:
            engine.close()


if __name__ == "__main__":
    main()
