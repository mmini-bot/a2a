"""A11 runner: one result per fixture, no aggregate PASS.

Usage:
    python3 -m bench.a11 --root /private/tmp/arch341-xxxx
    python3 -m bench.a11 --root ... --case 1,13,19 --list

The runner is intentionally boring: it builds the context named by the fixture,
calls the fixture, and records the checks the fixture made.  A fixture that
cannot be driven is BLOCKED with the reason; an exception is FAIL with the
traceback.  Neither is ever reported as PASS.
"""
import argparse
import json
import sys
import traceback
from pathlib import Path

from .a11_base import BLOCKED, FAIL, PASS, Context, FixtureFailure, Result
from . import paths
from .a11_cases_a import FIXTURES as FIXTURES_A
from .a11_cases_b import FIXTURES as FIXTURES_B
from .a11_cases_c import FIXTURES as FIXTURES_C


def all_fixtures():
    return list(FIXTURES_A) + list(FIXTURES_B) + list(FIXTURES_C)


def run_one(run_root, spec):
    result = Result(spec["case"], spec["name"], spec["mode"], spec["expected"])
    ctx = None
    try:
        ctx = Context(run_root, result, mode=spec["mode"],
                      literal=spec["literal"], nodes=spec["nodes"],
                      roster=spec["roster"], clock_start=spec["clock_start"],
                      node_kwargs=spec["node_kwargs"])
        spec["run"](ctx)
    except FixtureFailure as exc:
        result.block(str(exc))
    except Exception:
        result.verdict = FAIL
        result.error = traceback.format_exc()
    finally:
        if ctx is not None:
            ctx.node.close()
    return result


def run(run_root, only=None, verbose=True):
    run_root = paths.assert_bench_root(run_root)
    fixtures = all_fixtures()
    if only:
        wanted = {value.strip() for value in only.split(",") if value.strip()}
        fixtures = [f for f in fixtures if f["case"] in wanted]
    results = []
    for spec in fixtures:
        result = run_one(run_root, spec)
        results.append(result)
        if verbose:
            print("%-7s %-4s %-16s %s" % (result.verdict, result.case,
                                          result.mode, result.name), flush=True)
            if result.verdict != PASS:
                for check in result.checks:
                    if not check["ok"]:
                        print("        check: %s actual=%r expected=%r" % (
                            check["label"], check["actual"], check["expected"]))
                if result.blocked:
                    print("        blocked: %s" % result.blocked)
                if result.error:
                    print("        error: %s" % result.error.strip().splitlines()[-1])
    return results


def write_report(run_root, results, started, ended):
    out_dir = Path(run_root) / "evidence"
    out_dir.mkdir(mode=0o700, exist_ok=True)
    jsonl = out_dir / "a11.jsonl"
    with jsonl.open("w", encoding="utf-8") as out:
        for result in results:
            out.write(json.dumps(result.to_dict(), sort_keys=True) + "\n")
    counts = {PASS: 0, FAIL: 0, BLOCKED: 0}
    for result in results:
        counts[result.verdict] = counts.get(result.verdict, 0) + 1
    summary = {"run_root": str(run_root), "started": started, "ended": ended,
               "fixtures": len(results), "counts": counts,
               "results": [result.to_dict() for result in results]}
    path = out_dir / "a11.json"
    path.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    return summary, jsonl, path


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, help="an arch341-* run root")
    parser.add_argument("--case", help="comma-separated case numbers")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args(argv)
    root = paths.assert_bench_root(args.root)
    if args.list:
        for spec in all_fixtures():
            print("%-4s %-16s %s" % (spec["case"], spec["mode"], spec["name"]))
        return 0
    started = __import__("datetime").datetime.now().isoformat(timespec="seconds")
    results = run(root, only=args.case)
    ended = __import__("datetime").datetime.now().isoformat(timespec="seconds")
    summary, jsonl, path = write_report(root, results, started, ended)
    print(json.dumps(summary["counts"], sort_keys=True))
    print("evidence: %s %s" % (jsonl, path))
    return 0 if summary["counts"].get(FAIL, 0) == 0 and summary["counts"].get(BLOCKED, 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
