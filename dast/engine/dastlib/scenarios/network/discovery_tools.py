"""External-tool adapters for network discovery."""

from __future__ import annotations

import concurrent.futures
import os
import shutil
import subprocess

from dastlib import kernel as kernel_mod


def run_external_tool(cmd, **kwargs):
    """Run an optional discovery CLI and return its completed process, or ``None``."""
    tool_name = cmd[0]
    if shutil.which(tool_name) is None:
        print(f"perimeter-discover: '{tool_name}' not installed — skipping this source")
        return None
    timeout = kwargs.pop("timeout", kernel_mod.HANG_BACKSTOP_SECONDS)
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
    except Exception as err:
        print(f"perimeter-discover: '{tool_name}' failed: {err}")
        return None


def stream_external_tool(cmd, out_path, *, stdin_text=""):
    """Stream an optional tool into ``out_path`` and retain partial output on failure."""
    tool_name = cmd[0]
    with open(out_path, "w", encoding="utf-8") as out_fh:
        if shutil.which(tool_name) is None:
            print(f"perimeter-discover: '{tool_name}' not installed — skipping this source")
            return False
        try:
            completed = subprocess.run(
                cmd,
                input=stdin_text,
                stdout=out_fh,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            print(
                f"perimeter-discover: '{tool_name}' hung and was cut loose — keeping the partial "
                f"output in {os.path.basename(out_path)}"
            )
            return False
        except OSError as err:
            print(f"perimeter-discover: '{tool_name}' failed: {err}")
            return False
    return completed.returncode == 0


def enumerate_subdomains(seed_domains, recon_dir, cfg):
    """Run subfinder chunks concurrently and return their de-duplicated partial union."""
    seed_domains = sorted({d.strip().rstrip(".") for d in (seed_domains or []) if d.strip()})
    if not seed_domains:
        return set(), "no seed domain reached it"
    if shutil.which("subfinder") is None:
        return set(), "the tool is not installed, so no subdomain was enumerated"

    chunk_size = int(cfg.get("subfinder_chunk_size") or 10)
    workers = int(cfg.get("subfinder_workers") or 8)
    source_timeout = int(cfg.get("subfinder_source_timeout_s") or 120)
    threads = int(cfg.get("subfinder_threads") or 20)
    run_external_tool(["subfinder", "-up"])
    chunks = [seed_domains[i : i + chunk_size] for i in range(0, len(seed_domains), chunk_size)]

    def run_chunk(index, domains):
        chunk_file = os.path.join(recon_dir, f"subfinder-chunk-{index}.txt")
        with open(chunk_file, "w", encoding="utf-8") as handle:
            handle.write("\n".join(domains) + "\n")
        out_file = os.path.join(recon_dir, f"subfinder-chunk-{index}.out")
        completed = stream_external_tool(
            [
                "subfinder",
                "-all",
                "-silent",
                "-timeout",
                str(source_timeout),
                "-t",
                str(threads),
                "-dL",
                chunk_file,
            ],
            out_file,
        )
        try:
            with open(out_file, encoding="utf-8") as handle:
                return {line.strip() for line in handle if line.strip()}, completed
        except OSError as err:
            print(f"perimeter-discover: subfinder chunk {index} left no readable output: {err}")
            return set(), completed

    merged = set()
    complete = truncated = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_chunk, index, chunk) for index, chunk in enumerate(chunks)]
        for future in concurrent.futures.as_completed(futures):
            subdomains, completed = future.result()
            merged |= subdomains
            if completed:
                complete += 1
            else:
                truncated += 1
    return merged, (
        f"{len(merged)} subdomain(s) over {len(seed_domains)} seed domain(s) in "
        f"{len(chunks)} chunk(s) x{chunk_size} ({complete} complete, {truncated} cut short with their "
        f"partial output kept, {workers} workers)"
    )
