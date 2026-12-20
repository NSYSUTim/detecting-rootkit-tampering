"""Lifecycle/input adapter using the pinned author's collector and shift code."""
from __future__ import annotations

import ast
import contextlib
import ctypes
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import threading
import time
from types import SimpleNamespace
import typing


def extract_definitions(path, names, environment):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = [node for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names]
    if {node.name for node in nodes} != set(names):
        raise RuntimeError("pinned upstream definitions are missing")
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), environment)


class TraceEngine:
    def __init__(self, source, config):
        import numpy as np
        from scipy.stats import chi2
        from bcc import BPF

        self.np, self.source, self.config = np, Path(source), config
        specification = importlib.util.spec_from_file_location("pinned_trace_classes", self.source / "data_classes.py")
        data = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(data)
        self.data = data
        self.environment = dict(vars(typing))
        self.environment.update(np=np, chi2=chi2, gzip=gzip, json=json, os=os, sys=__import__("sys"),
                                experiment_from_json=data.experiment_from_json)
        extract_definitions(self.source / "evaluate.py",
                            ("Intervals", "get_quantile_vals", "get_stats_shift", "get_crits_shift"), self.environment)
        self.native_intervals = self.environment["Intervals"]
        self.model = None
        self.pending = None
        self.quantiles = np.linspace(0, 1 - 1 / (config["trace_quantiles"] + 1), config["trace_quantiles"] + 1)[1:]
        self.collector = dict(BPF=BPF, os=os, sys=__import__("sys"), threading=threading,
                              subprocess=__import__("subprocess"), Event=data.Event,
                              sleep=time.sleep, args=SimpleNamespace(executable="ls"),
                              MAGIC_STRING="caraxes")
        measured_kernel = (Path(__file__).resolve().parent / "trace_kernel_measured.c").read_text(encoding="utf-8")
        if measured_kernel.count("12345") != 1:
            raise RuntimeError("unexpected upstream collector-PID placeholder")
        # The upstream loop calls str.replace without retaining its return value.
        # Apply its intended collector-PID substitution before either BPF build.
        measured_kernel = measured_kernel.replace("12345", str(os.getpid()))
        self.collector["open"] = lambda name, *a, **k: io.StringIO(measured_kernel) if name == "kernel.c" else open(name, *a, **k)
        tree = ast.parse((self.source / "probing.py").read_text(encoding="utf-8"))
        nodes = []
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id in
                    ("probe_points", "programs", "detection_PIDs", "output") for target in node.targets):
                nodes.append(node)
            elif isinstance(node, ast.For) and isinstance(node.iter, ast.Name) and node.iter.id == "probe_points":
                nodes.append(node)
            elif isinstance(node, ast.FunctionDef) and node.name in ("run_detection_once", "run_detection"):
                nodes.append(node)
        if len(nodes) != 7:
            raise RuntimeError(f"unexpected pinned collector layout: {len(nodes)} nodes")
        old = Path.cwd()
        try:
            os.chdir(self.source)
            exec(compile(ast.Module(body=nodes, type_ignores=[]), str(self.source / "probing.py"), "exec"), self.collector)
        finally:
            os.chdir(old)
        self.point_names = list(self.collector["programs"])
        self._drain(discard=True)

    def _drain(self, discard=False):
        for name, program in self.collector["programs"].items():
            self.collector["probe_point"] = name
            self.collector["bpf_prog"] = program
            program.ring_buffer_consume()
        if discard:
            self.collector["output"] = []

    def _intervals(self, events):
        # Preserve the author's entire Intervals body; replace only serialized input.
        experiment = SimpleNamespace(events=events)
        environment = self.environment
        original_gzip, original_json = environment["gzip"], environment["json"]
        original_loader = environment["experiment_from_json"]
        environment["gzip"] = SimpleNamespace(open=lambda *a, **k: contextlib.nullcontext(None))
        environment["json"] = SimpleNamespace(load=lambda stream: experiment)
        environment["experiment_from_json"] = lambda value: value
        try:
            return self.native_intervals("memory.json.gz", "", "fun")
        finally:
            environment["gzip"], environment["json"] = original_gzip, original_json
            environment["experiment_from_json"] = original_loader

    def scan(self, directory, hidden=False, training=False):
        collector = self.collector
        self._drain(discard=True)
        for program in collector["programs"].values():
            table = program["reserve_failures"]
            table[ctypes.c_int(0)] = table.Leaf(0)
        collector.update(DIR_NAME=str(directory), detection_PIDs=[], output=[], finished=False)
        errors = []

        def run():
            try:
                collector["run_detection"](self.config["trace_iterations"], not hidden)
            except BaseException as error:
                errors.append(repr(error))
            finally:
                collector["finished"] = True

        thread = threading.Thread(target=run)
        thread.start()
        deadline = time.monotonic() + self.config["request_timeout_seconds"] - 10
        while not collector["finished"]:
            if time.monotonic() > deadline:
                raise TimeoutError("native trace collection exceeded deadline")
            for name, program in collector["programs"].items():
                collector["probe_point"] = name
                collector["bpf_prog"] = program
                program.ring_buffer_poll(5)
            time.sleep(0.0005)
        thread.join()
        self._drain()
        lost = {name: int(program["reserve_failures"][ctypes.c_int(0)].value)
                for name, program in collector["programs"].items()}
        if errors:
            raise RuntimeError("; ".join(errors))
        pids = set(collector["detection_PIDs"])
        events = sorted(event for event in collector["output"] if event.pid in pids)
        if not events:
            raise RuntimeError("no target events")
        first = events[0].timestamp
        for event in events:
            event.timestamp -= first
        interval = self._intervals(events)
        values, counts = self.environment["get_quantile_vals"]([interval], self.quantiles)
        event_counts = {}
        for event in events:
            by_point = event_counts.setdefault(event.pid, {})
            by_point[event.probe_point] = by_point.get(event.probe_point, 0) + 1
        complete = len(pids) == self.config["trace_iterations"] and set(event_counts) == pids
        for by_point in event_counts.values():
            for point in ("iterate_dir", "filldir64", "verify_dirent_name", "touch_atime"):
                complete &= by_point.get(point+"-enter", 0) > 0
                complete &= by_point.get(point+"-enter", 0) == by_point.get(point+"-return", 0)
        complete &= not any(lost.values())
        pvalues = {}
        if not training:
            if self.model is None:
                raise RuntimeError("normal model not fitted")
            mean, variance, inverse, observations = self.model
            pvalues = self.environment["get_crits_shift"](mean, variance, inverse, observations, values, counts, self.quantiles)
            if not pvalues or any(not self.np.isfinite(value) for value in pvalues.values()):
                raise RuntimeError("no finite shift decision")
        alarm = None if training or not complete else any(value < self.config["trace_alpha"] for value in pvalues.values())
        self.pending = (events, event_counts)
        return dict(measurement_valid=bool(complete), alarm=alarm,
                    verdict="invalid" if not complete else ("training" if training else ("alarm" if alarm else "no_alarm")),
                    iterations=len(pids), event_count=len(events),
                    interval_counts=counts, features={name: value[0].tolist() for name, value in values.items()},
                    pvalues={name: float(value) for name, value in pvalues.items()},
                    reserve_failure_counter_available=True, reserve_failures=lost,
                    quality_scope="all 100 target PIDs present; matched four active-function enter/return counts; zero ring reserve failures across all ten probes")

    def fit(self, rows):
        values, observations = {}, {}
        for row in rows:
            for name, vector in row["features"].items():
                values.setdefault(name, []).append(self.np.asarray(vector))
                observations[name] = observations.get(name, 0) + row["interval_counts"][name]
        mean, variance, inverse = self.environment["get_stats_shift"](values, len(rows))
        self.model = mean, variance, inverse, observations
        return {"batches": len(rows), "features": sorted(mean), "quantiles": self.quantiles.tolist(),
                "mean": {name: value.tolist() for name, value in mean.items()},
                "variance": {name: value.tolist() for name, value in variance.items()},
                "covariance_inverse": {name: value.tolist() for name, value in inverse.items()},
                "observations": observations}

    def persist(self, destination):
        if self.pending is None:
            return
        events, event_counts = self.pending
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        indices = {name: index for index, name in enumerate(self.point_names)}
        pack = struct.Struct("<QIIH").pack
        with gzip.open(destination.with_suffix(".events.bin.gz"), "xb", compresslevel=1) as stream:
            block = bytearray()
            for event in events:
                block.extend(pack(event.timestamp, event.pid, event.tgid, indices[event.probe_point]))
                if len(block) >= 1 << 20:
                    stream.write(block)
                    block.clear()
            if block:
                stream.write(block)
        destination.with_suffix(".events.json").write_text(json.dumps(dict(
            schema="<QIIH little-endian timestamp_ns,pid,tgid,point_index", points=self.point_names,
            events=len(events), per_pid_counts=event_counts)), encoding="utf-8")
        self.pending = None
        self.collector["output"] = []

    def close(self):
        for program in self.collector["programs"].values():
            program.cleanup()
