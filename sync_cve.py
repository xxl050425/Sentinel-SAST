"""Command-line updater for NVD, CISA KEV, and configured advisory feeds."""

import argparse
import json
import time

from cve_catalog import CVE_CATALOG


def main():
    parser = argparse.ArgumentParser(description="Synchronize Sentinel vulnerability intelligence catalogs")
    parser.add_argument("--full", action="store_true", help="download the complete NVD CVE catalog")
    args = parser.parse_args()
    result = {"mode": "full" if args.full else "incremental", "startedAt": time.strftime("%Y-%m-%d %H:%M:%S")}
    CVE_CATALOG._set_metadata("external_sync", json.dumps({"running": True, "mode": result["mode"], "startedAt": result["startedAt"]}))
    errors = []
    try:
        result["kevImported"] = CVE_CATALOG.update_kev()
    except Exception as exc:
        errors.append("CISA KEV: %s" % exc)
    result["localAdvisories"] = {}
    source_items = CVE_CATALOG.status().get("knownSources", {}).get("items", [])
    for item in source_items:
        if not item.get("active") or item.get("adapter") != "normalized-advisory-feed":
            continue
        source = item["id"].upper()
        try:
            result["localAdvisories"][source] = CVE_CATALOG.sync_local_advisory_source(source)
        except Exception as exc:
            errors.append("%s: %s" % (source, exc))
    try:
        result["nvdImported"] = CVE_CATALOG.sync_nvd(full=args.full)
    except Exception as exc:
        errors.append("NVD: %s" % exc)
    result["finishedAt"] = time.strftime("%Y-%m-%d %H:%M:%S")
    result["errors"] = errors
    progress_raw = CVE_CATALOG._metadata("nvd_sync_progress")
    try:
        progress = json.loads(progress_raw) if progress_raw else {}
    except ValueError:
        progress = {}
    progress.update({"running": False, "finishedAt": result["finishedAt"], "errors": errors})
    CVE_CATALOG._set_metadata("nvd_sync_progress", json.dumps(progress, ensure_ascii=False))
    CVE_CATALOG._set_metadata("last_sync_summary", json.dumps({
        "kev": result.get("kevImported", 0), "nvd": result.get("nvdImported", 0),
        "localAdvisories": result["localAdvisories"], "full": args.full,
        "errors": errors, "at": result["finishedAt"],
    }, ensure_ascii=False))
    result["catalog"] = CVE_CATALOG.status()
    CVE_CATALOG._set_metadata("external_sync", json.dumps({"running": False, "mode": result["mode"], "finishedAt": result["finishedAt"], "errors": errors}))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(1 if errors else 0)


if __name__ == "__main__":
    main()
