"""
cli.py - Command-line entry point for PCAP Profiler.

Usage:
    python cli.py --pcap <file.pcap> [--threshold 0.3] [--top 20] [--output html|json|text]
"""

import argparse
import sys
import logging
from pathlib import Path
from collections import Counter

import ingestor
import fusion
import report

# ── ANSI colour codes ─────────────────────────────────────────────────────────
RESET = "\033[0m"
BOLD  = "\033[1m"
DIM   = "\033[2m"

COLOURS = {
    "C2_BEACON":         "\033[91m",       # bright red
    "DNS_TUNNEL":        "\033[95m",       # bright magenta
    "DATA_EXFIL":        "\033[93m",       # bright yellow
    "ENCRYPTED_CHANNEL": "\033[94m",       # bright blue
    "LATERAL_MOVEMENT":  "\033[96m",       # bright cyan
    "SPAMBOT":           "\033[33m",       # dark yellow / orange
    "SUSPICIOUS":        "\033[38;5;208m", # orange
    "CLEAN":             "\033[92m",       # bright green
}

# Banner — hollow outline style, white
BANNER = (
    ' _____   _____          _____     _____  _____   ____  ______ \n'
    '|  __ \\ / ____|   /\\   |  __ \\   |  __ \\|  __ \\ / __ \\|  ____|\n'
    '| |__) | |       /  \\  | |__) |  | |__) | |__) | |  | | |__   \n'
    '|  ___/| |      / /\\ \\ |  ___/   |  ___/|  _  /| |  | |  __|  \n'
    '| |    | |____ / ____ \\| |       | |    | | \\ \\| |__| | |     \n'
    '|_|     \\_____/_/    \\_\\_|       |_|    |_|  \\_/____/|_|     \n'
)

BANNER_SUBTITLE = "          BEHAVIOUR PROFILER \u2014 forensic network flow analyser"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s %(message)s",
    datefmt="%H:%M:%S",
)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="PCAP Behaviour Profiler \u2014 forensic network flow analyser",
    )
    p.add_argument("--pcap", required=True,
                   help="Path to .pcap / .pcapng file")
    p.add_argument("--threshold", type=float, default=0.30,
                   help="Fused-score threshold for flagging flows (default: 0.30)")
    p.add_argument("--output", choices=["html", "json", "text"], default="text",
                   help="Report format (default: text)")
    p.add_argument("--top", type=int, default=30,
                   help="Number of top flows to display in terminal (default: 30)")
    p.add_argument("--min-packets", type=int, default=3,
                   help="Minimum packet count to keep a flow (default: 3)")
    p.add_argument("--no-colour", action="store_true",
                   help="Disable colour output (useful for piping / logging)")
    return p.parse_args()


def _score_colour(score: float) -> str:
    if score >= 0.70:
        return "\033[91m"   # bright red
    if score >= 0.50:
        return "\033[93m"   # yellow
    if score >= 0.30:
        return "\033[96m"   # cyan
    return "\033[92m"       # green


def _colour_label(label: str) -> str:
    col = COLOURS.get(label, "\033[37m")
    return f"{col}{BOLD}{label}{RESET}"


def _colour_score(score: float) -> str:
    col = _score_colour(score)
    return f"{col}{score:>9.3f}{RESET}"


def _score_bar(score: float, width: int = 10) -> str:
    filled = int(score * width)
    empty  = width - filled
    col    = _score_colour(score)
    return f"{col}{'█' * filled}{DIM}{'░' * empty}{RESET}"


def _summary_bar(fraction: float, width: int = 10) -> str:
    """Bar for the summary table — fixed width, cyan."""
    filled = int(fraction * width)
    empty  = width - filled
    return f"\033[96m{'█' * filled}{DIM}{'░' * empty}{RESET}"


def _col(text: str, width: int) -> str:
    return str(text)[:width].ljust(width)


def _print_step(n: int, total: int, text: str, colour: bool = True) -> None:
    col = "\033[96m" if colour else ""
    rst = RESET if colour else ""
    print(f"{col}[{n}/{total}]{rst} {text}")


def print_results(scored_flows, threshold: float,
                  top: int = 30, colour: bool = True) -> None:

    total   = len(scored_flows)
    flagged = sum(1 for f in scored_flows if f.fused_score >= threshold)

    sep  = "=" * 94
    dash = "-" * 92

    print(f"\n{BOLD}{sep}{RESET}")
    flagged_col = "\033[91m" if colour and flagged else ""
    print(
        f"  {BOLD}RESULTS{RESET} \u2014 "
        f"{BOLD}{total}{RESET} flows analysed | "
        f"{flagged_col}{BOLD}{flagged} flagged{RESET} "
        f"(threshold={threshold})"
    )
    print(f"{BOLD}{sep}{RESET}")

    print(
        f"  {'#':<4} {'Flow':<42} {'Proto':<6} "
        f"{'Beacon':>9} {'Entropy':>9} {'Asym':>9} {'DNS':>9} "
        f"{'Fused':>9}  {'Bar':<12} Label"
    )
    print(f"  {dash}")

    for i, flow in enumerate(scored_flows[:top], start=1):
        flag = f"{BOLD}*{RESET}" if flow.fused_score >= threshold else " "

        if colour:
            b       = _colour_score(flow.beacon_score)
            e       = _colour_score(flow.entropy_score)
            a       = _colour_score(flow.asymmetry_score)
            d       = _colour_score(flow.dns_score)
            f_score = _colour_score(flow.fused_score)
            bar     = _score_bar(flow.fused_score)
            label   = _colour_label(flow.threat_label)
        else:
            b       = f"{flow.beacon_score:>9.3f}"
            e       = f"{flow.entropy_score:>9.3f}"
            a       = f"{flow.asymmetry_score:>9.3f}"
            d       = f"{flow.dns_score:>9.3f}"
            f_score = f"{flow.fused_score:>9.3f}"
            bar     = ""
            label   = flow.threat_label

        print(
            f"  {i:<4} {_col(flow.flow_id, 42)} {flow.protocol.upper():<6} "
            f"{b} {e} {a} {d} {f_score}  {bar} {flag}{label}"
        )

    if len(scored_flows) > top:
        print(
            f"\n  {DIM}... and {len(scored_flows) - top} more flows "
            f"(--top {len(scored_flows)} to show all | "
            f"--output html for full interactive report){RESET}"
        )

    # Summary counts
    print(f"\n{BOLD}{sep}{RESET}")
    counts = Counter(f.threat_label for f in scored_flows)
    for label, count in sorted(counts.items(), key=lambda x: -x[1]):
        col = COLOURS.get(label, "\033[37m") if colour else ""
        rst = RESET if colour else ""
        bar = _summary_bar(count / total) if colour else ""
        print(f"  {col}{BOLD}{label:<22}{rst}  {count:>4}  {bar}")
    print(f"{BOLD}{sep}{RESET}\n")


def main() -> None:
    args   = parse_args()
    colour = not args.no_colour

    # Banner — bright white, WPScan style
    if colour:
        print(f"\033[97m\n{BANNER}{RESET}")
        print(f"\033[37m{BANNER_SUBTITLE}{RESET}\n")
    else:
        print(f"\n{BANNER}")
        print(f"{BANNER_SUBTITLE}\n")

    # Legend
    if colour:
        print("  Legend: ", end="")
        for label, col in COLOURS.items():
            if label != "CLEAN":
                print(f"{col}{BOLD}{label}{RESET}  ", end="")
        print("\n")

    # Step 1: Ingest
    _print_step(1, 3, f"Ingesting {args.pcap} ...", colour)
    flows, dns_queries = ingestor.ingest_pcap(args.pcap)
    print(f"     \u2192 {len(flows)} flows, {len(dns_queries)} DNS queries extracted")

    if not flows and not dns_queries:
        print("No flows extracted \u2014 check your PCAP file.")
        sys.exit(1)

    # Step 2: Detect & fuse
    _print_step(2, 3, "Running detectors ...", colour)
    scored_flows = fusion.run_all_detectors(
        flows, dns_queries, threshold=args.threshold
    )
    print("     \u2192 beacon, entropy, asymmetry, DNS detectors complete")

    print_results(scored_flows, threshold=args.threshold,
                  top=args.top, colour=colour)

    # Step 3: Report
    _print_step(3, 3, "Generating reports ...", colour)
    Path("reports").mkdir(exist_ok=True)
    stem = Path(args.pcap).stem

    if args.output == "html":
        out_path = f"reports/{stem}_report.html"
        report.generate_html(scored_flows, args.pcap, out_path,
                             threshold=args.threshold)
        print(f"     \u2192 HTML report: {out_path}")

    elif args.output == "json":
        out_path = f"reports/{stem}_report.json"
        report.generate_json(scored_flows, out_path)
        print(f"     \u2192 JSON report: {out_path}")

    else:
        print("     \u2192 Text output printed above")

    grn = "\033[92m" if colour else ""
    rst = RESET if colour else ""
    print(f"\n{grn}{BOLD}Done.{rst}\n")


if __name__ == "__main__":
    main()
