"""Draw the comparison charts. Needs the "plots" extra."""

import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import PathPatch
from matplotlib.path import Path as Shape

from ml_ids.detector import Detector
from ml_ids.evaluate import evaluate
from ml_ids.labels import BENIGN, Schedule

INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
COLORS = {"rules": "#257de0", "model": "#f47230"}
ORDER = ("sT", "sR", "sV", "sS", "sU", "sO", "firewall_on")
TEXT = {
    "en": {
        "percent": "{:.0f}%",
        "thousand": "1,000",
        "scans": ("Connect (sT)", "RPC (sR)", "Version (sV)", "SYN (sS)", "UDP (sU)", "IP protocol (sO)", "Behind firewall"),
        "methods": {"rules": "Basic rules", "model": "Isolation Forest"},
        "recall": "Basic rules match or beat the model on every scan type",
        "recall_sub": "Share of 30-second scan windows detected (number of windows in brackets)",
        "ports": "Fast scans stand out; scans behind the firewall look normal",
        "ports_sub": "Ports tried on one host in 30 seconds, median by scan type (log scale)",
        "limit": "Monday's maximum, normal traffic: {}",
    },
    "es": {
        "percent": "{:.0f} %",
        "thousand": "1.000",
        "scans": ("Connect (sT)", "RPC (sR)", "Versión (sV)", "SYN (sS)", "UDP (sU)", "Protocolo IP (sO)", "Con cortafuegos"),
        "methods": {"rules": "Reglas básicas", "model": "Isolation Forest"},
        "recall": "Las reglas igualan o superan al modelo en todos los escaneos",
        "recall_sub": "Ventanas de escaneo de 30 segundos detectadas (entre paréntesis, cuántas hay)",
        "ports": "Los escaneos rápidos destacan; con cortafuegos parecen tráfico normal",
        "ports_sub": "Puertos probados en un equipo en 30 segundos, mediana por escaneo (escala logarítmica)",
        "limit": "Máximo del lunes, tráfico normal: {}",
    },
}


def read(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def bar(ax, y: float, start: float, end: float, height: float, color: str) -> None:
    """Draw a horizontal bar that is square at the baseline and rounded at its end."""
    to_data = ax.transData.inverted().transform
    (x0, y0), (x1, y1) = ax.transData.transform([(start, y - height / 2), (end, y + height / 2)])
    r = min(4 * ax.figure.dpi / 100, x1 - x0, abs(y1 - y0) / 2) * np.sign([1, y1 - y0])
    points = [
        (x0, y0), (x1 - r[0], y0), (x1, y0), (x1, y0 + r[1]),
        (x1, y1 - r[1]), (x1, y1), (x1 - r[0], y1), (x0, y1), (x0, y0),
    ]
    codes = [Shape.MOVETO, Shape.LINETO, Shape.CURVE3, Shape.CURVE3, Shape.LINETO,
             Shape.CURVE3, Shape.CURVE3, Shape.LINETO, Shape.CLOSEPOLY]
    ax.add_patch(PathPatch(Shape(to_data(points), codes), facecolor=color, linewidth=0, zorder=2))


def canvas(title: str, subtitle: str, names: list[str]):
    figure, ax = plt.subplots(figsize=(9, 5.4), dpi=200)
    figure.subplots_adjust(left=0.2, right=0.95, top=0.78, bottom=0.09)
    figure.text(0.03, 0.94, title, fontsize=14, fontweight="bold", color=INK, va="center")
    figure.text(0.03, 0.885, subtitle, fontsize=10, color=MUTED, va="center")
    ax.set_ylim(len(names) - 0.5, -0.5)
    ax.set_yticks(range(len(names)), names, color=INK, fontsize=10)
    ax.tick_params(length=0, colors=MUTED)
    ax.tick_params(axis="y", labelcolor=INK)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines[:].set_visible(False)
    return figure, ax


def plot_recall(results: list[dict], text: dict, target: Path) -> None:
    by_key = {(row["method"], row["scan"]): row for row in results}
    names = [f"{n} ({by_key['model', s]['windows']})" for n, s in zip(text["scans"], ORDER)]
    figure, ax = canvas(text["recall"], text["recall_sub"], names)
    ax.set_xlim(0, 1.08)
    ax.set_xticks(np.arange(0, 1.01, 0.25), [text["percent"].format(t) for t in range(0, 101, 25)])
    for i, scan in enumerate(ORDER):
        for method, offset in (("rules", -0.18), ("model", 0.18)):
            value = by_key[method, scan]["recall"]
            if value:
                bar(ax, i + offset, 0, value, 0.32, COLORS[method])
            ax.text(value + 0.012, i + offset, text["percent"].format(value * 100), va="center", fontsize=9, color=INK)
    handles = [plt.Rectangle((0, 0), 1, 1, color=COLORS[m]) for m in ("rules", "model")]
    figure.legend(
        handles, [text["methods"][m] for m in ("rules", "model")], loc="center left",
        bbox_to_anchor=(0.02, 0.825), ncols=2, frameon=False, fontsize=10, labelcolor=INK,
        handlelength=1, handleheight=1,
    )
    figure.savefig(target)
    plt.close(figure)


def plot_ports(monday: list[dict], friday: list[dict], text: dict, target: Path) -> None:
    limit = max(float(row["max_ports_per_host"]) for row in monday)
    figure, ax = canvas(text["ports"], text["ports_sub"], list(text["scans"]))
    ax.set_xscale("log")
    ax.set_xlim(0.8, 2000)
    ax.set_xticks([1, 10, 100, 1000], ["1", "10", "100", text["thousand"]])
    ax.minorticks_off()
    ax.axvline(limit, color=MUTED, linewidth=1.5, linestyle=(0, (4, 2.7)), zorder=1)
    ax.text(limit * 1.08, -0.62, text["limit"].format(f"{limit:.0f}"), fontsize=9, color=MUTED, va="bottom")
    for i, scan in enumerate(ORDER):
        value = np.median([float(r["max_ports_per_host"]) for r in friday if r["label"] == scan])
        ax.plot(value, i, "o", markersize=10, color=COLORS["rules"], markeredgecolor="white", markeredgewidth=1.5, zorder=3)
        ax.text(value * 1.18, i, f"{value:.0f}", va="center", fontsize=9, color=INK)
    figure.savefig(target)
    plt.close(figure)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("model", "monday", "friday", "schedule", "folder"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    detector, schedule = Detector.load(args.model), Schedule.load(args.schedule)
    monday, friday = read(args.monday), read(args.friday)
    size = detector.window_seconds
    kept = [
        row for row in friday
        if row["label"] != BENIGN
        and not schedule.is_excluded(int(row["window_start"]), int(row["window_start"]) + size)
    ]
    results = evaluate(detector, friday, schedule)
    args.folder.mkdir(parents=True, exist_ok=True)
    for language, text in TEXT.items():
        plot_recall(results, text, args.folder / f"recall_{language}.png")
        plot_ports(monday, kept, text, args.folder / f"ports_{language}.png")


if __name__ == "__main__":
    main()
