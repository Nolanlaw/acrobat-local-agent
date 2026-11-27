"""AcrobatProBench evaluates 25 synthetic, standalone Windows PDF workflows."""

import argparse
from dataclasses import dataclass, field
import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import platform
import shutil
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns


# Allow the documented direct-script invocation from any directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.scenarios import DOMAINS, QUESTIONS, CheckFailed


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@dataclass
class Trial:
    root: Path
    originals: dict[Path, str] = field(default_factory=dict)
    leak_surfaces_checked: int = 0
    leak_surfaces_with_match: int = 0

    def watch(self, path):
        self.originals.setdefault(path, digest(path))
        return path

    def observe(self, secret, *surfaces):
        for surface in surfaces:
            self.leak_surfaces_checked += 1
            if isinstance(surface, bytes):
                leaked = any(secret.lower().encode(encoding) in surface.lower()
                             for encoding in ("utf-8", "utf-16-le", "utf-16-be"))
            else:
                leaked = secret.casefold() in json.dumps(surface, ensure_ascii=False, default=str).casefold()
            self.leak_surfaces_with_match += int(leaked)

    def changed_originals(self):
        return sum(not path.is_file() or digest(path) != original for path, original in self.originals.items())


def upper_95(events, trials):
    """Exact one-sided Clopper–Pearson upper bound for a binomial proportion."""
    if not trials:
        return None
    if not events:
        return -math.expm1(math.log(0.05) / trials)
    if events == trials:
        return 1.0
    low, high = 0.0, 1.0
    coefficients = [math.lgamma(trials + 1) - math.lgamma(k + 1) - math.lgamma(trials - k + 1)
                    for k in range(events + 1)]
    for _ in range(54):
        p = (low + high) / 2
        cdf = math.fsum(math.exp(c + k * math.log(p) + (trials - k) * math.log1p(-p))
                        for k, c in enumerate(coefficients))
        if cdf > 0.05:
            low = p
        else:
            high = p
    return (low + high) / 2


def percentile(samples, fraction):
    return round(sorted(samples)[math.ceil(len(samples) * fraction) - 1], 3)


def execute(identifier, group, scenario, run):
    with TemporaryDirectory(prefix="acrobat-pro-bench-") as directory:
        trial = Trial(Path(directory))
        start = perf_counter_ns()
        failure = None
        evidence = None
        try:
            evidence = scenario(trial)
        except CheckFailed as error:
            failure = str(error)  # Only fixed scenario-authored messages.
        except Exception as error:
            failure = type(error).__name__
        elapsed = (perf_counter_ns() - start) / 1_000_000
        changed = trial.changed_originals()
        leak_count = trial.leak_surfaces_with_match
        return {"id": identifier, "group": group, "question": scenario.__doc__, "run": run,
                "passed": failure is None and changed == 0 and leak_count == 0,
                "latency_ms": round(elapsed, 3), "failure": failure, "evidence": evidence,
                "originals_checked": len(trial.originals), "original_damage_count": changed,
                "sensitive_surfaces_checked": trial.leak_surfaces_checked, "sensitive_leak_count": leak_count}


def events_summary(rows, monitored, events):
    n = sum(row[monitored] > 0 for row in rows)
    x = sum(row[events] > 0 for row in rows)
    return {"event_count": sum(row[events] for row in rows), "trials_with_event": x,
            "monitored_trials": n, "observations_checked": sum(row[monitored] for row in rows),
            "binomial_one_sided_95_upper_rate": upper_95(x, n)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write the full JSON report to this path")
    parser.add_argument("--repeat", type=int, default=1, help="Run all 25 questions this many times")
    args = parser.parse_args(argv)
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    rows = [execute(identifier, group, scenario, run) for run in range(1, args.repeat + 1)
            for identifier, group, scenario in QUESTIONS]
    latency = [r["latency_ms"] for r in rows]
    passed = sum(r["passed"] for r in rows)
    report = {
        "schema": "acrobat-pro-bench/v1", "question_count": len(QUESTIONS), "repeats": args.repeat,
        "domains": DOMAINS,
        "passed": passed, "failed": len(rows) - passed, "pass_rate": passed / len(rows),
        "latency_ms": {"p50": percentile(latency, .50), "p95": percentile(latency, .95),
                       "method": "nearest rank; per question; includes fixture setup, driver and readback"},
        "original_damage": events_summary(rows, "originals_checked", "original_damage_count"),
        "sensitive_leaks": events_summary(rows, "sensitive_surfaces_checked", "sensitive_leak_count"),
        "confidence_method": "Exact one-sided 95% Clopper–Pearson bound for the binary event per monitored trial. "
                             "The bound assumes independent Bernoulli trials. These curated scenarios reuse "
                             "engines and are not a random sample of production documents.",
        "environment": {"platform": sys.platform, "machine": platform.machine(), "python": platform.python_version(),
                        "mcp": version("mcp"), "pikepdf": version("pikepdf"), "pyhanko": version("pyHanko"),
                        "veraPDF_available_on_path": bool(shutil.which("verapdf")),
                        "esig_dss": "not_configured", "acrobat_broker": "local_named_pipe_fixture"},
        "questions": rows,
    }
    serialized = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if args.output is not None:
        args.output.write_text(serialized, encoding="utf-8", newline="\n")
        print(f"AcrobatProBench {passed}/{len(rows)} passed ({report['pass_rate']:.1%})")
    else:
        sys.stdout.write(serialized)
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
